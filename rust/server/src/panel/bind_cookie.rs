//! Limited browser handoff. Cookie possession is not authentication here.
use super::{AppState, authenticate_global_request, bearer};
use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header::SET_COOKIE},
    response::{IntoResponse, Response},
};
use std::sync::Arc;

pub(super) const NAME: &str = "oauth_bind_access_token";

// The experimental listener is loopback HTTP. Forwarding hints may only
// tighten Secure, never authorize a client, select a host or loosen scope.
pub(crate) fn secure(request: &Request) -> bool {
    request
        .uri()
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
        || request
            .headers()
            .get_all("x-forwarded-proto")
            .iter()
            .any(|v| {
                v.as_bytes()
                    .split(|b| *b == b',')
                    .any(|s| s.trim_ascii().eq_ignore_ascii_case(b"https"))
            })
}

fn cookie(token: &str, secure: bool) -> Option<HeaderValue> {
    // A validated compact JWT uses only unreserved query characters. Never
    // put a raw Authorization header, cookie input or form value here.
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let flag = if secure { "; Secure" } else { "" };
    let mut value = HeaderValue::from_str(&format!(
        "{NAME}={token}; Path=/api/v1/auth/oauth; Max-Age=600; HttpOnly{flag}; SameSite=Lax"
    ))
    .ok()?;
    value.set_sensitive(true);
    Some(value)
}

pub(crate) async fn issue(State(state): State<Arc<AppState>>, request: Request) -> Response {
    if let Err(response) = authenticate_global_request(&state, &request).await {
        return response;
    }
    let token = match bearer(request.headers()) {
        Ok(token) => token,
        Err(response) => return response,
    };
    let Some(header) = cookie(token, secure(&request)) else {
        return super::error(StatusCode::UNAUTHORIZED, "INVALID_TOKEN", "Invalid token");
    };
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(SET_COOKIE, header);
    response
}
