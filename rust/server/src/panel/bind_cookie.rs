//! Only a verified header can issue the handoff. The provider GET must
//! independently verify the cookie against current user credentials.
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

fn compact(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn cookie(token: &str, secure: bool) -> Option<HeaderValue> {
    // A validated compact JWT uses only unreserved query characters. Never
    // put a raw Authorization header, cookie input or form value here.
    if !compact(token) {
        return None;
    }
    Some(scoped(NAME, token, OAUTH_PATH, secure))
}

pub(super) const OAUTH_PATH: &str = "/api/v1/auth/oauth";

// Values here are validated compact JWTs, raw-base64url strings or empty.
pub(super) fn scoped(
    name: &'static str,
    token: &str,
    path: &'static str,
    secure: bool,
) -> HeaderValue {
    let age = if token.is_empty() { 0 } else { 600 };
    let flag = if secure { "; Secure" } else { "" };
    let mut value = HeaderValue::from_str(&format!(
        "{name}={token}; Path={path}; Max-Age={age}; HttpOnly{flag}; SameSite=Lax"
    ))
    .expect("validated OAuth cookie");
    value.set_sensitive(true);
    value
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

pub(super) fn pairs(headers: &axum::http::HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|b| *b == b';'))
        .filter_map(|part| {
            let mut fields = part.trim_ascii().splitn(2, |b| *b == b'=');
            let name = std::str::from_utf8(fields.next()?.trim_ascii()).ok()?;
            let raw = fields.next()?;
            let value = raw
                .strip_prefix(b"\"")
                .and_then(|s| s.strip_suffix(b"\""))
                .unwrap_or(raw);
            Some((name, value))
        })
}

pub(super) async fn target(panel: &super::Panel, headers: &axum::http::HeaderMap) -> Option<i64> {
    let (_, raw) = pairs(headers).find(|(name, _)| *name == NAME)?;
    if raw.len() > sub2api_auth::MAX_TOKEN_BYTES {
        return None;
    }
    // Go applies QueryUnescape once. A JWT never contains literal form
    // delimiters. Reject them before decoding so no suffix can be ignored.
    let raw = std::str::from_utf8(raw).ok()?.trim();
    if raw.is_empty() || raw.contains(['&', '=']) {
        return None;
    }
    let (token, _) = form_urlencoded::parse(raw.as_bytes()).next()?;
    if !compact(&token) {
        return None;
    }
    let now = super::SystemTime::now()
        .duration_since(super::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    let claims = super::validate_jwt(&token, &panel.secret, now).ok()?;
    if claims.user_id <= 0 {
        return None;
    }
    let user = panel.store.identity_by_id(claims.user_id).await.ok()?;
    let version = super::derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    (user.status == "active" && version == claims.token_version).then_some(user.id)
}
