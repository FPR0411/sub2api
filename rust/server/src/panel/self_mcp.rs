//! User MCP management. Grant inventory and revocation remain available when
//! the operator disables the public MCP endpoint, just as in Go.
use super::*;
use axum::{
    Router,
    http::{HeaderValue, header},
    middleware,
    routing::{delete, get},
};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, Ipv6Addr};
use sub2api_store::self_mcp::McpError;

const DISABLED: &str = "MCP is disabled; set MCP_PUBLIC_URL to enable it";
const INVALID: &str = "MCP public URL is not configured correctly";

pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    let mcp = Router::new()
        .route("/api/v1/user/mcp/config", get(config))
        .route("/api/v1/user/mcp/grants", get(grants))
        .route("/api/v1/user/mcp/grants/{id}", delete(revoke))
        .route("/api/v1/user/mcp/authorize", get(authorize).post(authorize))
        .route_layer(middleware::map_response(no_store));
    router.merge(mcp)
}

async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

// Parse the exact, unescaped path before any URL normalization. Do not accept
// userinfo, alternate paths, queries (even empty), fragments or host escapes.
fn resource_url(configured: Option<&str>) -> Result<String, &'static str> {
    let raw = configured.unwrap_or_default().trim();
    if raw.is_empty() {
        return Err(DISABLED);
    }
    if raw.len() > 2048 {
        return Err(INVALID);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(INVALID)?;
    let authority = rest.strip_suffix("/api/v1/mcp").ok_or(INVALID)?;
    let (loopback, port) = if let Some(ipv6) = authority.strip_prefix('[') {
        let (host, tail) = ipv6.split_once(']').ok_or(INVALID)?;
        let ip = host.parse::<Ipv6Addr>().map_err(|_| INVALID)?;
        let local = ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|addr| addr.is_loopback());
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':').ok_or(INVALID)?)
        };
        (local, port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        {
            return Err(INVALID);
        }
        let local = host.eq_ignore_ascii_case("localhost")
            || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
        (local, port)
    };
    if let Some(port) = port
        && (!port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().unwrap_or(0) == 0)
    {
        return Err(INVALID);
    }
    if !(scheme.eq_ignore_ascii_case("https") || (loopback && scheme.eq_ignore_ascii_case("http")))
    {
        return Err(INVALID);
    }
    Ok(raw.to_ascii_lowercase())
}

fn resource(state: &AppState) -> Result<String, &'static str> {
    resource_url(
        state
            .config
            .panel
            .as_ref()
            .and_then(|p| p.mcp_public_url.as_deref()),
    )
}

async fn config(State(state): State<Arc<AppState>>, request: Request) -> Response {
    if let Err(response) = authenticate_global_request(&state, &request).await {
        return response;
    }
    match resource(&state) {
        Ok(url) => crate::auth_http::success(json!({"resource":url})),
        Err(message) => handler_error(StatusCode::SERVICE_UNAVAILABLE, 503, message),
    }
}

async fn authorize(State(state): State<Arc<AppState>>, request: Request) -> Response {
    if let Err(response) = authenticate_global_request(&state, &request).await {
        return response;
    }
    if let Err(message) = resource(&state) {
        return handler_error(StatusCode::SERVICE_UNAVAILABLE, 503, message);
    }
    // An operator-provided resource URL is not an authorization server. Do not
    // preview, approve, deny, or redirect without client verification, PKCE,
    // admin role/step-up enforcement, and a working code/token exchange.
    handler_error(
        StatusCode::NOT_IMPLEMENTED,
        501,
        "MCP OAuth authorization is not implemented in this backend",
    )
}

async fn grants(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let user = &auth.user;
    let version = derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    match panel.store.user_mcp_grants(user, version).await {
        Ok(items) => crate::auth_http::success(Value::Array(items)),
        Err(_) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    }
}

async fn revoke(
    State(state): State<Arc<AppState>>,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let result = match path {
        Ok(Path(id)) => panel.store.revoke_owned_mcp_grant(&auth.user, &id).await,
        Err(_) => Err(McpError::Missing),
    };
    match result {
        Ok(()) => crate::auth_http::success(json!({"revoked":true})),
        Err(McpError::Missing) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "code":404,"reason":"MCP_GRANT_NOT_FOUND","message":"MCP authorization not found"
            })),
        )
            .into_response(),
        Err(_) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    }
}
