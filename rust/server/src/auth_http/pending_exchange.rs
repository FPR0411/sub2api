//! Validate Vue's optional decision and the two pending cookies. No login,
//! profile adoption, identity writes or session consumption at this boundary.
use super::{AppState, Panel, bad_request, bounded_body, clock, failure, peer, rate, unavailable};
use crate::panel::{bind_cookie, oauth_logout};
use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::Response,
};
use std::sync::Arc;
use sub2api_store::profile::PendingExchange;

// Go checks the type of *every* occurrence of a recognized field. Parsing
// through Value first could hide an invalid value behind a later valid one.
#[derive(Default)]
struct Decision {
    display_name: Option<bool>,
    avatar: Option<bool>,
}
struct DecisionVisitor;
impl<'de> serde::de::Visitor<'de> for DecisionVisitor {
    type Value = Decision;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an optional OAuth adoption object")
    }
    fn visit_unit<E>(self) -> Result<Decision, E> {
        Ok(Decision::default())
    }
    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Decision, M::Error> {
        let mut choice = Decision::default();
        while let Some(key) = map.next_key::<String>()? {
            if key.eq_ignore_ascii_case("adopt_display_name") {
                choice.display_name = map.next_value()?;
            } else if key.eq_ignore_ascii_case("adopt_avatar") {
                choice.avatar = map.next_value()?;
            } else {
                map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(choice)
    }
}
fn decision(bytes: &[u8]) -> Result<Decision, Response> {
    if bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Ok(Decision::default());
    }
    let mut json = serde_json::Deserializer::from_slice(bytes);
    serde::Deserializer::deserialize_any(&mut json, DecisionVisitor)
        .and_then(|choice| json.end().map(|_| choice))
        .map_err(|_| bad_request("Invalid request: malformed JSON body"))
}

fn problem(status: PendingExchange) -> Response {
    use PendingExchange::*;
    let (code, reason, message) = match status {
        NotFound => (
            StatusCode::NOT_FOUND,
            "PENDING_AUTH_SESSION_NOT_FOUND",
            "pending auth session not found",
        ),
        BrowserMismatch => (
            StatusCode::UNAUTHORIZED,
            "PENDING_AUTH_BROWSER_MISMATCH",
            "pending auth completion code does not match this browser session",
        ),
        Consumed => (
            StatusCode::UNAUTHORIZED,
            "PENDING_AUTH_SESSION_CONSUMED",
            "pending auth session has already been used",
        ),
        Expired => (
            StatusCode::UNAUTHORIZED,
            "PENDING_AUTH_SESSION_EXPIRED",
            "pending auth session has expired",
        ),
        InvalidCompletion => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "PENDING_AUTH_COMPLETION_INVALID",
            "pending auth completion payload is invalid",
        ),
        Unsupported => (
            StatusCode::NOT_IMPLEMENTED,
            "PENDING_AUTH_COMPLETION_UNSUPPORTED",
            "pending OAuth completion is not yet supported",
        ),
    };
    failure(code, reason, message)
}

async fn preflight(panel: &Panel, request: Request) -> Result<Response, Response> {
    rate(
        &panel.auth_state,
        "oauth-pending-exchange",
        &peer(&request),
        20,
        clock()?,
    )?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    let _decision = decision(&bounded_body(body).await?)?;
    let status = match oauth_logout::pending_session(&parts.headers) {
        None => Ok(PendingExchange::NotFound),
        Some(token) => match oauth_logout::pending_browser(&parts.headers) {
            None => Ok(PendingExchange::BrowserMismatch),
            Some(browser) => panel.store.inspect_pending_exchange(&token, &browser).await,
        },
    };
    let mut response = match status {
        Ok(PendingExchange::Unsupported) => return Ok(problem(PendingExchange::Unsupported)),
        Ok(status) => problem(status),
        Err(_) => unavailable(),
    };
    oauth_logout::clear_pending(&mut response, secure);
    Ok(response)
}

pub(crate) async fn exchange(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let mut reply = match state.panel.as_ref() {
        Some(panel) => preflight(panel, request).await.unwrap_or_else(|e| e),
        None => unavailable(),
    };
    reply
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply
}
