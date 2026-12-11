//! Experimental local-mock transport, not a production account/billing path.
//! Reservations protect configured payload capacities; they are not RSS figures.
use super::{
    AppState, api_error, authorized,
    config::{ConfigError, RelayMode, RuntimeConfig},
};
use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, State},
    http::{HeaderValue, Request, StatusCode, header},
    response::Response,
};
use futures_util::{Stream, StreamExt};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use sub2api_resource::{ByteBudget, Reservation};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};

pub(super) struct Transport {
    client: reqwest::Client,
    target: reqwest::Url,
    token: Option<HeaderValue>,
    slots: Arc<Semaphore>,
    request_bytes: ByteBudget,
    response_bytes: ByteBudget,
}

// The lease must stay with the downstream body, even after the handler returns.
struct Lease {
    _slot: OwnedSemaphorePermit,
    _request: Reservation,
    _response: Reservation,
}

// HTTP engines may keep yielded Bytes after the body object is dropped. The
// owner follows every Bytes clone/slice, so refund waits for the last payload.
struct HeldBytes {
    bytes: Bytes,
    _lease: Arc<Lease>,
}
impl AsRef<[u8]> for HeldBytes {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}
fn held_bytes(bytes: Bytes, lease: Arc<Lease>) -> Bytes {
    Bytes::from_owner(HeldBytes {
        bytes,
        _lease: lease,
    })
}

impl Transport {
    pub(super) fn new(config: &mut RuntimeConfig) -> Result<Option<Self>, ConfigError> {
        if config.relay_mode == RelayMode::Disabled {
            return Ok(None);
        }
        let mut target = reqwest::Url::parse(
            config
                .upstream_base_url
                .as_deref()
                .ok_or(ConfigError("local mock upstream is missing"))?,
        )
        .map_err(|_| ConfigError("upstream URL is invalid"))?;
        let prefix = target.path().trim_end_matches('/');
        let path = if prefix.ends_with("/v1") {
            format!("{prefix}/chat/completions")
        } else {
            format!("{prefix}/v1/chat/completions")
        };
        target.set_path(&path);
        let token = config
            .upstream_api_key
            .take()
            .map(|key| {
                let mut value = HeaderValue::from_str(&format!("Bearer {key}"))
                    .map_err(|_| ConfigError("upstream token is invalid"))?;
                value.set_sensitive(true);
                Ok::<_, ConfigError>(value)
            })
            .transpose()?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(config.limits.header_timeout_seconds))
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(15))
            .http2_initial_stream_window_size(65535u32)
            .http2_initial_connection_window_size(262144u32)
            .build()
            .map_err(|_| ConfigError("cannot initialize the upstream HTTP client"))?;
        Ok(Some(Self {
            client,
            target,
            token,
            slots: Arc::new(Semaphore::new(config.limits.max_concurrent_requests)),
            request_bytes: ByteBudget::new(config.limits.request_budget_bytes)
                .map_err(|_| ConfigError("invalid request budget"))?,
            response_bytes: ByteBudget::new(config.limits.response_budget_bytes)
                .map_err(|_| ConfigError("invalid response budget"))?,
        }))
    }
    fn admit(&self, config: &RuntimeConfig) -> Option<Lease> {
        let slot = self.slots.clone().try_acquire_owned().ok()?;
        let request = self
            .request_bytes
            .try_reserve(config.limits.max_request_bytes)?;
        let response = self
            .response_bytes
            .try_reserve(config.limits.max_response_bytes)?;
        Some(Lease {
            _slot: slot,
            _request: request,
            _response: response,
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum ReadFailure {
    #[error("body exceeds configured byte limit")]
    TooLarge,
    #[error("body allocation refused")]
    Allocation,
    #[error("body read failed")]
    Read,
    #[error("stream idle timeout")]
    Idle,
    #[error("request deadline exceeded")]
    Deadline,
    #[error("upstream chunk exceeds configured byte limit")]
    ChunkTooLarge,
}

/// Avoid collecting one metadata allocation per tiny HTTP chunk. Growth is
/// geometric but requested capacity never exceeds the protected payload cap.
fn append(buffer: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<(), ReadFailure> {
    if chunk.len() > limit.saturating_sub(buffer.len()) {
        return Err(ReadFailure::TooLarge);
    }
    let next = buffer.len() + chunk.len();
    if next > buffer.capacity() {
        let capacity = next
            .max(buffer.capacity().saturating_mul(2).max(4096))
            .min(limit);
        buffer
            .try_reserve_exact(capacity - buffer.len())
            .map_err(|_| ReadFailure::Allocation)?;
    }
    buffer.extend_from_slice(chunk);
    Ok(())
}

async fn read_request(body: Body, limit: usize, deadline: Instant) -> Result<Bytes, ReadFailure> {
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    loop {
        match timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => append(&mut bytes, &chunk, limit)?,
            Ok(Some(Err(_))) => return Err(ReadFailure::Read),
            Ok(None) => return Ok(Bytes::from(bytes)),
            Err(_) => return Err(ReadFailure::Deadline),
        }
    }
}

async fn next_upstream<S>(
    stream: &mut S,
    deadline: Instant,
    idle: Duration,
) -> Result<Option<Bytes>, ReadFailure>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    let until = deadline.min(Instant::now() + idle);
    match timeout_at(until, stream.next()).await {
        Ok(Some(Ok(chunk))) => Ok(Some(chunk)),
        Ok(Some(Err(_))) => Err(ReadFailure::Read),
        Ok(None) => Ok(None),
        Err(_) if Instant::now() >= deadline => Err(ReadFailure::Deadline),
        Err(_) => Err(ReadFailure::Idle),
    }
}

pub(super) async fn relay(State(state): State<Arc<AppState>>, request: Request<Body>) -> Response {
    let query_owned = request.uri().query().map(str::to_owned);
    let headers = request.headers().clone();
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    match super::api_key_gate::check(&state, &headers, query_owned.as_deref(), peer).await {
        super::api_key_gate::Gate::NoPanel => {
            if !authorized(&request, &state) {
                return api_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_api_key",
                    "Invalid or missing API key",
                );
            }
        }
        super::api_key_gate::Gate::Allowed => {}
        super::api_key_gate::Gate::Denied(response) => return *response,
    }
    if state.config.upstream_base_url.is_none() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_upstream",
            "No upstream is configured",
        );
    }
    let Some(transport) = &state.transport else {
        return api_error(
            StatusCode::NOT_IMPLEMENTED,
            "not_implemented",
            "Production relay and usage settlement are under development; only explicit local_mock transport is available",
        );
    };
    let limits = &state.config.limits;
    let Some(lease) = transport.admit(&state.config) else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "overloaded",
            "Request concurrency or byte budget is exhausted",
        );
    };
    let lease = Arc::new(lease);
    let deadline = Instant::now() + Duration::from_secs(limits.total_timeout_seconds);
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.parse::<u64>().ok())
        .is_some_and(|length| length > limits.max_request_bytes as u64)
    {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "Request body exceeds the configured byte limit",
        );
    }
    let body_until =
        deadline.min(Instant::now() + Duration::from_secs(limits.request_body_timeout_seconds));
    let bytes = match read_request(request.into_body(), limits.max_request_bytes, body_until).await
    {
        Ok(bytes) => bytes,
        Err(ReadFailure::TooLarge) => {
            return api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_too_large",
                "Request body exceeds the configured byte limit",
            );
        }
        Err(ReadFailure::Deadline) => {
            return api_error(
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "Request body timed out",
            );
        }
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "Cannot read request body",
            );
        }
    };
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
        || serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_err()
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "Request body must be a valid JSON object",
        );
    }
    let mut outgoing = transport
        .client
        .post(transport.target.clone())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::ACCEPT_ENCODING, "identity")
        .body(held_bytes(bytes, lease.clone()));
    if let Some(token) = &transport.token {
        outgoing = outgoing.header(header::AUTHORIZATION, token.clone());
    }
    let header_until =
        deadline.min(Instant::now() + Duration::from_secs(limits.header_timeout_seconds));
    let upstream = match timeout_at(header_until, outgoing.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) if error.is_timeout() => {
            return api_error(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                "Upstream connection timed out",
            );
        }
        Ok(Err(_)) => {
            return api_error(
                StatusCode::BAD_GATEWAY,
                "upstream_unavailable",
                "Cannot contact the configured upstream",
            );
        }
        Err(_) => {
            return api_error(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                "Upstream response headers timed out",
            );
        }
    };
    let status = upstream.status();
    if !status.is_success() {
        // Provider error strings can include secret URLs/headers. Do not echo.
        return api_error(status, "upstream_rejected", "Upstream rejected the request");
    }
    if upstream
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v != "identity")
    {
        return api_error(
            StatusCode::BAD_GATEWAY,
            "unsupported_encoding",
            "Upstream ignored the identity encoding requirement",
        );
    }
    let content_type = upstream
        .headers()
        .get(header::CONTENT_TYPE)
        .cloned()
        .unwrap_or(HeaderValue::from_static("application/json"));
    let streaming = content_type.to_str().is_ok_and(|s| {
        s.split(';')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("text/event-stream"))
    });
    let idle = Duration::from_secs(limits.stream_idle_timeout_seconds);
    let max_chunk = limits.max_stream_chunk_bytes;
    let body = if streaming {
        let output = async_stream::stream! {
            let hold = lease;
            let mut source = upstream.bytes_stream();
            loop {
                match next_upstream(&mut source, deadline, idle).await {
                    Ok(Some(chunk)) if chunk.len() > max_chunk => { yield Err(ReadFailure::ChunkTooLarge); break; }
                    Ok(Some(chunk)) => { yield Ok(held_bytes(chunk, hold.clone())); }
                    Ok(None) => break,
                    Err(error) => { yield Err(error); break; }
                }
            }
        };
        Body::from_stream(output)
    } else {
        if upstream
            .content_length()
            .is_some_and(|length| length > limits.max_response_bytes as u64)
        {
            return api_error(
                StatusCode::BAD_GATEWAY,
                "upstream_too_large",
                "Upstream body exceeds the configured byte limit",
            );
        }
        let mut source = upstream.bytes_stream();
        let mut bytes = Vec::new();
        loop {
            match next_upstream(&mut source, deadline, idle).await {
                Ok(Some(chunk)) if chunk.len() <= max_chunk => {
                    if append(&mut bytes, &chunk, limits.max_response_bytes).is_err() {
                        return api_error(
                            StatusCode::BAD_GATEWAY,
                            "upstream_too_large",
                            "Upstream body exceeds the configured byte budget",
                        );
                    }
                }
                Ok(Some(_)) => {
                    return api_error(
                        StatusCode::BAD_GATEWAY,
                        "upstream_chunk_too_large",
                        "Upstream chunk exceeds the configured byte limit",
                    );
                }
                Ok(None) => break,
                Err(ReadFailure::Idle | ReadFailure::Deadline) => {
                    return api_error(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream_timeout",
                        "Upstream response body timed out",
                    );
                }
                Err(_) => {
                    return api_error(
                        StatusCode::BAD_GATEWAY,
                        "upstream_read_failed",
                        "Cannot read upstream response",
                    );
                }
            }
        }
        let bytes = Bytes::from(bytes);
        Body::from_stream(async_stream::stream! {
            let hold = lease;
            yield Ok::<_, ReadFailure>(held_bytes(bytes, hold.clone()));
        })
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, content_type);
    if streaming {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        response
            .headers_mut()
            .insert("x-accel-buffering", HeaderValue::from_static("no"));
    }
    response
}
