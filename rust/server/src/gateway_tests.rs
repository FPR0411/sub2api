use super::*;
use axum::{body::Bytes, http::HeaderMap, routing::MethodRouter};
use http_body_util::BodyExt;
use std::{
    convert::Infallible,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tower::ServiceExt;

const KEY: &str = "sk-local-test-0000000000000000";
const UPSTREAM_KEY: &str = "upstream-test-token-not-a-user-key";
const INPUT: &str = r#"{"model":"mock","messages":[{"role":"user","content":"你好"}]}"#;
const OUTPUT: &str = r#"{"id":"mock-1","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#;

struct Mock {
    base: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn start_mock(handler: MethodRouter) -> Mock {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route("/v1/chat/completions", handler);
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Mock {
        base: format!("http://{address}/v1"),
        task,
    }
}
fn mock_config(mock: &Mock) -> config::RuntimeConfig {
    config::RuntimeConfig {
        relay_mode: config::RelayMode::LocalMock,
        api_keys: vec![KEY.into()],
        upstream_base_url: Some(mock.base.clone()),
        upstream_api_key: Some(UPSTREAM_KEY.into()),
        limits: config::Limits {
            max_request_bytes: 4096,
            request_budget_bytes: 8192,
            max_response_bytes: 4096,
            response_budget_bytes: 8192,
            max_stream_chunk_bytes: 4096,
            ..config::Limits::default()
        },
        ..config::RuntimeConfig::default()
    }
}
fn request(body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("authorization", format!("Bearer {KEY}"))
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap()
}
async fn counted_mock() -> (Mock, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let mock = start_mock(post(move || {
        let c = counter.clone();
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            ([("content-type", "application/json")], OUTPUT)
        }
    }))
    .await;
    (mock, calls)
}

#[tokio::test]
async fn forwards_raw_json_without_forwarding_client_secrets_or_upstream_cookies() {
    let seen = Arc::new(Mutex::new(None::<(HeaderMap, Bytes)>));
    let capture = seen.clone();
    let mock = start_mock(post(move |incoming: Request<Body>| {
        let capture = capture.clone();
        async move {
            let headers = incoming.headers().clone();
            let bytes = axum::body::to_bytes(incoming.into_body(), 4096)
                .await
                .unwrap();
            *capture.lock().unwrap() = Some((headers, bytes));
            (
                [
                    ("content-type", "application/json"),
                    ("set-cookie", "do-not-forward=private"),
                ],
                OUTPUT,
            )
        }
    }))
    .await;
    let app = application(mock_config(&mock)).unwrap();
    let mut input = request(INPUT);
    input
        .headers_mut()
        .insert("cookie", "session=private".parse().unwrap());
    input.headers_mut().insert(
        "proxy-authorization",
        "Basic client-secret".parse().unwrap(),
    );
    input
        .headers_mut()
        .insert("x-api-key", "client-key-alias".parse().unwrap());
    let response = app.oneshot(input).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("set-cookie").is_none());
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        OUTPUT.as_bytes()
    );
    let captured = seen.lock().unwrap();
    let (headers, bytes) = captured
        .as_ref()
        .expect("upstream must actually receive a request");
    assert_eq!(bytes.as_ref(), INPUT.as_bytes());
    assert_eq!(headers["authorization"], format!("Bearer {UPSTREAM_KEY}"));
    for name in ["cookie", "proxy-authorization", "x-api-key"] {
        assert!(
            headers.get(name).is_none(),
            "client credential header leaked: {name}"
        );
    }
}

#[tokio::test]
async fn invalid_json_is_rejected_before_contacting_upstream() {
    let (mock, calls) = counted_mock().await;
    let app = application(mock_config(&mock)).unwrap();
    assert_eq!(
        app.oneshot(request("{")).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unknown_length_request_cannot_exceed_body_limit() {
    let (mock, calls) = counted_mock().await;
    let app = application(mock_config(&mock)).unwrap();
    let body = Body::from_stream(futures_util::stream::iter([Ok::<_, Infallible>(
        Bytes::from(vec![b'x'; 8192]),
    )]));
    assert_eq!(
        app.oneshot(request(body)).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn sse_wire_bytes_are_preserved_without_json_reencoding() {
    const SSE: &str =
        ": ping\r\nevent: message\r\ndata: {\"text\":\"你好\"}\r\n\r\ndata: [DONE]\r\n\r\n";
    let mock = start_mock(post(|| async {
        let parts: Vec<_> = SSE
            .as_bytes()
            .chunks(7)
            .map(|p| Ok::<_, Infallible>(Bytes::copy_from_slice(p)))
            .collect();
        (
            [("content-type", "text/event-stream; charset=utf-8")],
            Body::from_stream(futures_util::stream::iter(parts)),
        )
    }))
    .await;
    let app = application(mock_config(&mock)).unwrap();
    let response = app
        .oneshot(request(r#"{"model":"mock","stream":true}"#))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        SSE.as_bytes()
    );
}

#[tokio::test]
async fn all_admission_guards_live_until_body_drop_and_then_recover() {
    for bottleneck in ["concurrency", "request", "response"] {
        let (mock, calls) = counted_mock().await;
        let mut cfg = mock_config(&mock);
        cfg.limits.max_concurrent_requests = if bottleneck == "concurrency" { 1 } else { 2 };
        if bottleneck == "request" {
            cfg.limits.request_budget_bytes = cfg.limits.max_request_bytes;
        }
        if bottleneck == "response" {
            cfg.limits.response_budget_bytes = cfg.limits.max_response_bytes;
        }
        let app = application(cfg).unwrap();
        let first = app.clone().oneshot(request(INPUT)).await.unwrap();
        assert_eq!(
            first.status(),
            StatusCode::OK,
            "first admission for {bottleneck}"
        );
        let rejected = app.clone().oneshot(request(INPUT)).await.unwrap();
        assert_eq!(
            rejected.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "must reject without waiting for {bottleneck}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "overload must not reach upstream"
        );
        drop(first);
        let recovered = app.oneshot(request(INPUT)).await.unwrap();
        assert_eq!(
            recovered.status(),
            StatusCode::OK,
            "drop must refund {bottleneck}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            recovered.into_body().collect().await.unwrap().to_bytes(),
            OUTPUT.as_bytes()
        );
    }
}

#[tokio::test]
async fn oversized_unknown_length_upstream_response_fails_and_does_not_leak_admission() {
    let mock = start_mock(post(|| async {
        let parts = [
            Ok::<_, Infallible>(Bytes::from(vec![b'x'; 4096])),
            Ok(Bytes::from(vec![b'x'; 4096])),
        ];
        (
            [("content-type", "application/json")],
            Body::from_stream(futures_util::stream::iter(parts)),
        )
    }))
    .await;
    let mut cfg = mock_config(&mock);
    cfg.limits.max_concurrent_requests = 1;
    let app = application(cfg).unwrap();
    for _ in 0..2 {
        let response = app.clone().oneshot(request(INPUT)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .len()
                < 1024
        );
    }
}

#[tokio::test]
async fn provider_failure_does_not_echo_credentials_from_body_or_url() {
    let mock = start_mock(post(|| async {
        (
            StatusCode::TOO_MANY_REQUESTS,
            format!("sensitive provider detail {UPSTREAM_KEY}"),
        )
    }))
    .await;
    let response = application(mock_config(&mock))
        .unwrap()
        .oneshot(request(INPUT))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes);
    assert!(!body.contains(UPSTREAM_KEY));
    assert!(!body.contains("127.0.0.1"));
}

#[tokio::test]
async fn yielded_http_frames_keep_the_lease_even_after_body_object_is_dropped() {
    for streaming in [false, true] {
        let mock = start_mock(post(move || async move {
            let content_type = if streaming {
                "text/event-stream"
            } else {
                "application/json"
            };
            ([("content-type", content_type)], OUTPUT)
        }))
        .await;
        let mut cfg = mock_config(&mock);
        cfg.limits.max_concurrent_requests = 1;
        let app = application(cfg).unwrap();
        let mut first_body = app
            .clone()
            .oneshot(request(INPUT))
            .await
            .unwrap()
            .into_body();
        let buffered_frame = first_body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert!(!buffered_frame.is_empty());
        // Hyper can buffer a yielded Bytes frame after dropping/polling the body.
        // Refunding here would admit more payload while old bytes remain live.
        drop(first_body);
        let refused = app.clone().oneshot(request(INPUT)).await.unwrap();
        assert_eq!(
            refused.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "buffered frame must retain its reservation, streaming={streaming}"
        );
        drop(buffered_frame);
        assert_eq!(
            app.oneshot(request(INPUT)).await.unwrap().status(),
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn stalled_request_body_times_out_without_upstream_contact_and_refunds_slot() {
    let (mock, calls) = counted_mock().await;
    let mut cfg = mock_config(&mock);
    cfg.limits.max_concurrent_requests = 1;
    cfg.limits.request_body_timeout_seconds = 1;
    let app = application(cfg).unwrap();
    let stalled = Body::from_stream(futures_util::stream::pending::<Result<Bytes, Infallible>>());
    let response = app.clone().oneshot(request(stalled)).await.unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        app.oneshot(request(INPUT)).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn upstream_header_timeout_is_sanitized_and_does_not_retry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let mock = start_mock(post(move || {
        let count = count.clone();
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<&'static str>().await
        }
    }))
    .await;
    let mut cfg = mock_config(&mock);
    cfg.limits.header_timeout_seconds = 1;
    let response = application(cfg)
        .unwrap()
        .oneshot(request(INPUT))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(!String::from_utf8_lossy(&body).contains(&mock.base));
}

#[tokio::test]
async fn idle_and_total_deadlines_abort_streams_instead_of_silent_success() {
    for heartbeat in [false, true] {
        let mock = start_mock(post(move || async move {
            let source = async_stream::stream! {
                yield Ok::<_, Infallible>(Bytes::from_static(b"data: {}\n\n"));
                if heartbeat {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                        yield Ok(Bytes::from_static(b": heartbeat\n\n"));
                    }
                } else { std::future::pending::<()>().await; }
            };
            (
                [("content-type", "text/event-stream")],
                Body::from_stream(source),
            )
        }))
        .await;
        let mut cfg = mock_config(&mock);
        cfg.limits.max_concurrent_requests = 1;
        cfg.limits.header_timeout_seconds = 1;
        cfg.limits.request_body_timeout_seconds = 1;
        cfg.limits.stream_idle_timeout_seconds = 1;
        cfg.limits.total_timeout_seconds = if heartbeat { 1 } else { 3 };
        let app = application(cfg).unwrap();
        let response = app.clone().oneshot(request(INPUT)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let error = response
            .into_body()
            .collect()
            .await
            .expect_err("incomplete SSE must end as an error, not successful EOF");
        assert!(
            error
                .to_string()
                .contains(if heartbeat { "deadline" } else { "idle" })
        );
        assert_eq!(
            app.oneshot(request(INPUT)).await.unwrap().status(),
            StatusCode::OK,
            "timed-out stream must refund admission"
        );
    }
}

struct DropNotice(Option<tokio::sync::oneshot::Sender<()>>);
impl Drop for DropNotice {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

#[tokio::test]
async fn dropping_downstream_actually_cancels_the_live_upstream_stream() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let sender = Arc::new(Mutex::new(Some(tx)));
    let mock = start_mock(post(move || {
        let tx = sender.lock().unwrap().take();
        async move {
            let source = async_stream::stream! {
                let _notice = DropNotice(tx);
                yield Ok::<_, Infallible>(Bytes::from_static(b"data: {}\n\n"));
                std::future::pending::<()>().await;
            };
            (
                [("content-type", "text/event-stream")],
                Body::from_stream(source),
            )
        }
    }))
    .await;
    let mut cfg = mock_config(&mock);
    cfg.limits.max_concurrent_requests = 1;
    let app = application(cfg).unwrap();
    let mut body = app
        .clone()
        .oneshot(request(INPUT))
        .await
        .unwrap()
        .into_body();
    let frame = body.frame().await.unwrap().unwrap();
    assert!(!frame.data_ref().unwrap().is_empty());
    drop(frame);
    drop(body);
    tokio::time::timeout(std::time::Duration::from_secs(3), rx)
        .await
        .expect("upstream must be canceled, not merely hidden downstream")
        .unwrap();
    assert_eq!(
        app.oneshot(request(INPUT)).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn upstream_redirects_are_not_followed_with_provider_credentials() {
    let (target, calls) = counted_mock().await;
    let redirect = format!("{}/chat/completions", target.base);
    let mock = start_mock(post(move || {
        let redirect = redirect.clone();
        async move { (StatusCode::TEMPORARY_REDIRECT, [("location", redirect)]) }
    }))
    .await;
    let response = application(mock_config(&mock))
        .unwrap()
        .oneshot(request(INPUT))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(response.headers().get("location").is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn missing_key_does_not_poll_an_indefinitely_stalled_body() {
    let (mock, calls) = counted_mock().await;
    let app = application(mock_config(&mock)).unwrap();
    let mut incoming = request(Body::from_stream(futures_util::stream::pending::<
        Result<Bytes, Infallible>,
    >()));
    incoming.headers_mut().remove("authorization");
    let response =
        tokio::time::timeout(std::time::Duration::from_millis(200), app.oneshot(incoming))
            .await
            .expect("authentication must precede body reads")
            .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
