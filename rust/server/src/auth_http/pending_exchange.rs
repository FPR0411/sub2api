//! Only a local LinuxDo fixture may confirm a binding, with optional name and avatar adoption.
//! Login completion needs a separate test-only opt-in and an existing owner.
use super::{AppState, Panel, bad_request, bounded_body, clock, failure, peer, rate, unavailable};
use crate::panel::{bind_cookie, linuxdo_exchange::MockExchange, oauth_logout};
use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::Response,
};
use std::sync::Arc;
use sub2api_store::profile::{
    LinuxDoFixtureChoice, LinuxDoFixtureReceipt, PendingExchange, linuxdo_avatar_allowed,
};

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

fn suggestion(redirect: &str, display_name: &str, avatar: &str) -> Option<Response> {
    let mut payload = projection(redirect, display_name, avatar)?;
    if payload.get("suggested_display_name").is_none()
        && payload.get("suggested_avatar_url").is_none()
    {
        return None;
    }
    payload["adoption_required"] = true.into();
    Some(super::success(payload))
}
pub(super) fn projection(
    redirect: &str,
    display_name: &str,
    avatar: &str,
) -> Option<serde_json::Value> {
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
    if name.chars().any(char::is_control) || (!url.is_empty() && !linuxdo_avatar_allowed(url)) {
        return None;
    }
    let mut payload = serde_json::json!({"redirect":redirect});
    if !name.is_empty() {
        payload["suggested_display_name"] = name.into();
    }
    if !url.is_empty() {
        payload["suggested_avatar_url"] = url.into();
    }
    Some(payload)
}

pub(super) fn unsupported() -> Response {
    failure(
        StatusCode::NOT_IMPLEMENTED,
        "PENDING_AUTH_COMPLETION_UNSUPPORTED",
        "pending OAuth completion is not yet supported",
    )
}

pub(super) fn outcome(status: PendingExchange) -> Response {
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
        InvalidRegistration => (
            StatusCode::BAD_REQUEST,
            "PENDING_AUTH_SESSION_INVALID",
            "pending auth registration context is invalid",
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
        AccountChoice {
            mut fields,
            display_name,
            avatar,
        } => {
            let Some(profile) = fields["redirect"]
                .as_str()
                .and_then(|r| projection(r, &display_name, &avatar))
            else {
                return unsupported();
            };
            for key in ["suggested_display_name", "suggested_avatar_url"] {
                if let Some(value) = profile.get(key) {
                    fields[key] = value.clone();
                }
            }
            return super::success(fields);
        }
        LoginUserNotFound => (StatusCode::NOT_FOUND, "USER_NOT_FOUND", "user not found"),
        LoginInactive => (
            StatusCode::FORBIDDEN,
            "USER_NOT_ACTIVE",
            "user is not active",
        ),
        LoginAdminOnly => (
            StatusCode::FORBIDDEN,
            "BACKEND_MODE_ADMIN_ONLY",
            "Backend mode is active. Only admin login is allowed.",
        ),
        Unavailable => return unavailable(),
        RegistrationContext | LoginEligible | Unsupported => return unsupported(),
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
    receipt: LinuxDoFixtureReceipt,
    choice: LinuxDoFixtureChoice,
    secure: bool,
) -> Option<Response> {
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
        .confirm_linuxdo_fixture(receipt, token, browser, choice)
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

// Never publish a prepared pair on rollback, cancellation, or an ambiguous
// commit. A concurrent winner instead triggers a fresh, read-only status check.
async fn complete(
    panel: &Panel,
    mock: &MockExchange,
    receipt: LinuxDoFixtureReceipt,
    token: &str,
    browser: &str,
    fingerprint: &str,
    choice: LinuxDoFixtureChoice,
) -> Result<Option<Response>, PendingExchange> {
    let prepared = panel
        .store
        .complete_linuxdo_fixture_login(
            receipt,
            token,
            browser,
            choice,
            |user, bound, redirect, name, avatar| {
                let profile = projection(redirect, name, avatar)?;
                let version = super::derived_token_version(
                    &user.email,
                    user.password_hash.expose_secret(),
                    0,
                );
                let now = clock().ok()?;
                let binding = if bound { fingerprint } else { "" };
                let (refresh, hold) = panel
                    .auth_state
                    .reserve_login(user.id, version, binding, now)
                    .ok()?;
                let mut pair =
                    super::signed_pair(panel, user, &refresh, hold.session(), now).ok()?;
                if let serde_json::Value::Object(fields) = profile {
                    pair.as_object_mut()?.extend(fields);
                }
                Some((hold, pair))
            },
        )
        .await
        .map_err(|_| PendingExchange::Unavailable)?;
    let Some(((hold, payload), user)) = prepared else {
        return Ok(None);
    };
    mock.forget(token);
    if panel.store.record_successful_login(&user).await.is_err() {
        eprintln!("Unable to record successful login activity");
    }
    let now = clock().map_err(|_| PendingExchange::Unavailable)?;
    hold.publish(now)
        .map_err(|_| PendingExchange::Unavailable)?;
    Ok(Some(super::success(payload)))
}

async fn preflight(
    panel: &Panel,
    fixture: Option<&MockExchange>,
    complete_login: bool,
    request: Request,
) -> Result<Response, Response> {
    let addr = peer(&request);
    rate(
        &panel.auth_state,
        "oauth-pending-exchange",
        &addr,
        20,
        clock()?,
    )?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    let choice = decision(&bounded_body(body).await?)?;
    let deny = |status| {
        let mut response = outcome(status);
        oauth_logout::clear_pending(&mut response, secure);
        response
    };
    let Some(token) = oauth_logout::pending_session(&parts.headers) else {
        return Ok(deny(PendingExchange::NotFound));
    };
    let Some(browser) = oauth_logout::pending_browser(&parts.headers) else {
        return Ok(deny(PendingExchange::BrowserMismatch));
    };
    let issued = fixture.and_then(|mock| mock.receipt(&token).map(|r| (mock, r)));
    // Dispatch by the original receipt before handling any adoption choices.
    // A login must never fall back to binding after a persisted intent change.
    let status = if let Some((mock, receipt)) = issued.filter(|(_, r)| r.is_login()) {
        let checked = panel
            .store
            .inspect_linuxdo_login(receipt, &token, &browser)
            .await;
        if complete_login && matches!(checked, Ok(PendingExchange::LoginEligible)) {
            // New decision on an existing-owner login: Go defaults omitted
            // fields independently. Binding below still requires both flags.
            let edits = LinuxDoFixtureChoice {
                adopt_name: choice.display_name.unwrap_or_default(),
                adopt_avatar: choice.avatar.unwrap_or_default(),
            };
            let fingerprint = super::binding(&addr, &parts.headers);
            match complete(panel, mock, receipt, &token, &browser, &fingerprint, edits).await {
                Ok(Some(mut response)) => {
                    oauth_logout::clear_pending(&mut response, secure);
                    return Ok(response);
                }
                Ok(None) => {
                    panel
                        .store
                        .inspect_linuxdo_login(receipt, &token, &browser)
                        .await
                }
                Err(status) => return Ok(deny(status)),
            }
        } else {
            checked
        }
    } else {
        if let (Some(adopt_name), Some(adopt_avatar), Some((mock, receipt))) =
            (choice.display_name, choice.avatar, issued)
        {
            let edits = LinuxDoFixtureChoice {
                adopt_name,
                adopt_avatar,
            };
            if let Some(result) =
                confirm(panel, &token, &browser, mock, receipt, edits, secure).await
            {
                return Ok(result);
            }
        }
        let request_suggestion = choice.avatar.is_none() && choice.display_name.is_none();
        panel
            .store
            .inspect_pending_exchange(&token, &browser, request_suggestion)
            .await
    };
    Ok(match status.unwrap_or(PendingExchange::Unavailable) {
        status @ (PendingExchange::Unsupported
        | PendingExchange::LoginEligible
        | PendingExchange::AccountChoice { .. }
        | PendingExchange::Suggestion { .. }) => outcome(status),
        other => deny(other),
    })
}

pub(crate) async fn exchange(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let fixture = state
        .linuxdo_mock
        .as_ref()
        .filter(|_| state.config.linuxdo_connect.local_pending_fixture);
    let mut reply = match state.panel.as_ref() {
        Some(panel) => preflight(
            panel,
            fixture,
            state.config.linuxdo_connect.local_login_fixture,
            request,
        )
        .await
        .unwrap_or_else(|e| e),
        None => unavailable(),
    };
    reply
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply
}
