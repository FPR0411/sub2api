//! Limited browser handoff. Cookie possession is not authentication here.
use super::{AppState, authenticate_global_request, bearer};
use axum::{
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{COOKIE, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use std::sync::Arc;

const NAME: &str = "oauth_bind_access_token";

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
    let age = if token.is_empty() { 0 } else { 600 };
    let flag = if secure { "; Secure" } else { "" };
    let mut value = HeaderValue::from_str(&format!(
        "{NAME}={token}; Path=/api/v1/auth/oauth; Max-Age={age}; HttpOnly{flag}; SameSite=Lax"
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

pub(crate) fn clear(response: &mut Response, secure: bool) {
    // The browser need not send this path-scoped cookie to /auth/logout.
    response.headers_mut().append(
        SET_COOKIE,
        cookie("", secure).expect("static cookie deletion"),
    );
}

pub(crate) fn pending_logout(headers: &HeaderMap) -> bool {
    headers.get_all(COOKIE).iter().any(|value| {
        value.as_bytes().split(|b| *b == b';').any(|pair| {
            let name = pair
                .split(|b| *b == b'=')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            // Match the exact baseline names, not an arbitrary application
            // preference containing "oauth". Never inspect the cookie value.
            matches!(
                name,
                b"dingtalk_oauth_bind_user"
                    | b"dingtalk_oauth_intent"
                    | b"dingtalk_oauth_redirect"
                    | b"dingtalk_oauth_state"
                    | b"email_oauth_affiliate"
                    | b"email_oauth_provider"
                    | b"email_oauth_redirect"
                    | b"email_oauth_state"
                    | b"linuxdo_oauth_bind_user"
                    | b"linuxdo_oauth_intent"
                    | b"linuxdo_oauth_redirect"
                    | b"linuxdo_oauth_state"
                    | b"linuxdo_oauth_verifier"
                    | b"oauth_pending_browser_session"
                    | b"oauth_pending_session"
                    | b"oauth_promo_code"
                    | b"oidc_oauth_bind_user"
                    | b"oidc_oauth_intent"
                    | b"oidc_oauth_nonce"
                    | b"oidc_oauth_redirect"
                    | b"oidc_oauth_state"
                    | b"oidc_oauth_verifier"
                    | b"wechat_oauth_bind_user"
                    | b"wechat_oauth_intent"
                    | b"wechat_oauth_mode"
                    | b"wechat_oauth_redirect"
                    | b"wechat_oauth_state"
                    | b"wechat_payment_oauth_context"
                    | b"wechat_payment_oauth_redirect"
                    | b"wechat_payment_oauth_scope"
                    | b"wechat_payment_oauth_state"
            )
        })
    })
}
