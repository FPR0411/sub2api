//! Pending session issuance is not authentication, account linking or a grant.
use super::{B64, Flow, OAUTH_PATH, cookie, scoped};
use crate::profile::local_return_path;
use axum::{
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{LOCATION, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use base64::Engine;
use std::fmt::Write;
use sub2api_store::profile::PendingLinuxDoFixture;
use zeroize::Zeroizing;

fn opaque_token() -> Option<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 24]);
    getrandom::fill(&mut *bytes).ok()?;
    let mut token = Zeroizing::new(String::with_capacity(48));
    for byte in bytes.iter() {
        write!(token, "{byte:02x}").ok()?;
    }
    Some(token)
}

pub(super) async fn issue(
    flow: &Flow<'_>,
    headers: &HeaderMap,
    target: i64,
    browser: &str,
    claims: &impl serde::Serialize,
) -> Option<Response> {
    let store = flow.fixture?;
    // Reserve first. A full cache cannot leave a committed orphan session.
    let mock = flow.mock?.0;
    let slot = mock.reserve_receipt()?;
    let token = opaque_token()?;
    let raw = cookie(headers, "linuxdo_oauth_redirect");
    let redirect = raw
        .as_ref()
        .map(|s| s.trim())
        .filter(|p| local_return_path(p) && !p.contains("://") && !p.chars().any(char::is_control))
        .unwrap_or("/dashboard");
    let promo = cookie(headers, "oauth_promo_code");
    let claims = serde_json::to_value(claims).ok()?;
    let receipt = store
        .create_linuxdo_fixture_session(PendingLinuxDoFixture {
            target,
            browser,
            token: &token,
            redirect,
            promo: promo.as_ref().map(|s| s.trim()),
            claims: &claims,
        })
        .await
        .ok()?;
    mock.remember(&token, receipt, slot)?;
    // Never send a usable cookie until COMMIT has been acknowledged.
    let mut response = StatusCode::FOUND.into_response();
    response
        .headers_mut()
        .insert(LOCATION, HeaderValue::from_static("/auth/linuxdo/callback"));
    let encoded = Zeroizing::new(B64.encode(token.as_bytes()));
    response.headers_mut().append(
        SET_COOKIE,
        scoped("oauth_pending_session", &encoded, OAUTH_PATH, flow.secure),
    );
    Some(response)
}
