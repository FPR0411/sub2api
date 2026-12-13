//! Only a local LinuxDo fixture may confirm a binding, with optional name adoption.
//! Never issue a login or accept client-supplied identity or target fields.
use super::{AppState, Panel, bad_request, bounded_body, clock, failure, peer, rate, unavailable};
use crate::panel::{bind_cookie, linuxdo_exchange::MockExchange, oauth_logout};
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

// Vue renders the avatar as an image. Never pass arbitrary schemes, credentials,
// ports, query parameters or off-site tracking URLs through this projection.
fn safe_avatar(url: &str) -> bool {
    [
        "https://linux.do/user_avatar/",
        "https://cdn.linux.do/user_avatar/",
    ]
    .iter()
    .any(|prefix| {
        url.strip_prefix(prefix).is_some_and(|tail| {
            tail.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            })
        })
    })
}
fn suggestion(redirect: &str, display_name: &str, avatar: &str) -> Option<Response> {
    if !crate::profile::local_return_path(redirect)
        || redirect.contains("://")
        || redirect.chars().any(char::is_control)
    {
        return None;
    }
    let path = redirect.split(['?', '#']).next()?;
    if path.contains('%') || path.split('/').any(|part| matches!(part, "." | "..")) {
        return None;
    }
    let name = display_name.trim();
    let url = avatar.trim();
    if (name.is_empty() && url.is_empty())
        || name.chars().any(char::is_control)
        || (!url.is_empty() && !safe_avatar(url))
    {
        return None;
    }
    let mut payload = serde_json::json!({"adoption_required":true,"redirect":redirect});
    if !name.is_empty() {
        payload["suggested_display_name"] = name.into();
    }
    if !url.is_empty() {
        payload["suggested_avatar_url"] = url.into();
    }
    Some(super::success(payload))
}

fn unsupported() -> Response {
    failure(
        StatusCode::NOT_IMPLEMENTED,
        "PENDING_AUTH_COMPLETION_UNSUPPORTED",
        "pending OAuth completion is not yet supported",
    )
}

fn outcome(status: PendingExchange) -> Response {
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
        Suggestion {
            redirect,
            display_name,
            avatar,
        } => {
            return suggestion(&redirect, &display_name, &avatar).unwrap_or_else(unsupported);
        }
        Unsupported => return unsupported(),
    };
    failure(code, reason, message)
}

// A prompt can be rendered only from bounded safe data. Keep the response
// private until the store verifies both original rows under lock and commits.
async fn confirm(
    panel: &Panel,
    token: &str,
    browser: &str,
    mock: &MockExchange,
    adopt_name: bool,
    secure: bool,
) -> Option<Response> {
    let receipt = mock.receipt(token)?;
    let checked = panel
        .store
        .inspect_pending_exchange(token, browser, true)
        .await;
    let Ok(PendingExchange::Suggestion {
        redirect,
        display_name,
        avatar,
    }) = checked
    else {
        return None;
    };
    let mut reply = suggestion(&redirect, &display_name, &avatar)?;
    match panel
        .store
        .confirm_linuxdo_fixture(receipt, token, browser, adopt_name)
        .await
    {
        Ok(true) => {
            mock.forget(token);
            oauth_logout::clear_pending(&mut reply, secure);
            Some(reply)
        }
        Ok(false) => None, // Re-read after waiting for logout or a competing winner.
        Err(_) => Some(failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "PENDING_AUTH_ADOPTION_APPLY_FAILED",
            "failed to apply oauth profile adoption",
        )),
    }
}

async fn preflight(
    panel: &Panel,
    fixture: Option<&MockExchange>,
    request: Request,
) -> Result<Response, Response> {
    rate(
        &panel.auth_state,
        "oauth-pending-exchange",
        &peer(&request),
        20,
        clock()?,
    )?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    let choice = decision(&bounded_body(body).await?)?;
    let request_suggestion = choice.avatar.is_none() && choice.display_name.is_none();
    let status = match oauth_logout::pending_session(&parts.headers) {
        None => Ok(PendingExchange::NotFound),
        Some(token) => match oauth_logout::pending_browser(&parts.headers) {
            None => Ok(PendingExchange::BrowserMismatch),
            Some(browser) => {
                if let Some(adopt_name) = choice.display_name
                    && choice.avatar == Some(false)
                    && let Some(mock) = fixture
                    && let Some(result) =
                        confirm(panel, &token, &browser, mock, adopt_name, secure).await
                {
                    return Ok(result);
                }
                panel
                    .store
                    .inspect_pending_exchange(&token, &browser, request_suggestion)
                    .await
            }
        },
    };
    let mut response = match status {
        Ok(status @ (PendingExchange::Unsupported | PendingExchange::Suggestion { .. })) => {
            return Ok(outcome(status));
        }
        Ok(status) => outcome(status),
        Err(_) => unavailable(),
    };
    oauth_logout::clear_pending(&mut response, secure);
    Ok(response)
}

pub(crate) async fn exchange(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let fixture = state
        .linuxdo_mock
        .as_ref()
        .filter(|_| state.config.linuxdo_connect.local_pending_fixture);
    let mut reply = match state.panel.as_ref() {
        Some(panel) => preflight(panel, fixture, request)
            .await
            .unwrap_or_else(|e| e),
        None => unavailable(),
    };
    reply
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply
}
