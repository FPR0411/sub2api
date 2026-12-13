//! A submitted mailbox can change the next screen, never confirm ownership.
use super::{
    AppState, Panel, bad_request, bounded_body, clock, failure, peer,
    pending_exchange::{outcome, projection, unsupported},
    rate, registration_captcha_error, registration_settings, unavailable, valid_address,
    valid_email,
};
use crate::panel::{bind_cookie, linuxdo_exchange::MockExchange, oauth_logout};
use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use sub2api_store::profile::{PendingExchange, ProfileError};

// Validate every known field, including ignored legacy tokens. Like Go,
// strings accept null without changing their previous value. No proof from
// the body can replace either HttpOnly cookie.
struct Recipient;
impl<'de> serde::de::Visitor<'de> for Recipient {
    type Value = String;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a pending verification request")
    }
    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<String, M::Error> {
        let mut email = String::new();
        while let Some(key) = map.next_key::<String>()? {
            match key.to_ascii_lowercase().as_str() {
                "email" => {
                    if let Some(value) = map.next_value()? {
                        email = value
                    }
                }
                "turnstile_token"
                | "tencent_captcha_ticket"
                | "tencent_captcha_randstr"
                | "pending_auth_token"
                | "pending_oauth_token" => {
                    map.next_value::<Option<String>>()?;
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(email)
    }
}
fn recipient(bytes: &[u8]) -> Result<String, Response> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let email = serde::Deserializer::deserialize_map(&mut json, Recipient)
        .and_then(|value| json.end().map(|_| value))
        .map_err(|_| bad_request("Invalid request: malformed JSON body"))?;
    if !valid_email(&email) || !valid_address(&email) {
        return Err(bad_request("Invalid request: a valid email is required"));
    }
    Ok(email.to_ascii_lowercase())
}

async fn handle(
    panel: &Panel,
    mock: Option<&MockExchange>,
    request: Request,
) -> Result<Response, Response> {
    rate(
        &panel.auth_state,
        "oauth-pending-send-verify-code",
        &peer(&request),
        5,
        clock()?,
    )?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    let email = recipient(&bounded_body(body).await?)?;
    // Go's backend-mode middleware allows pending continuations. Do not use
    // the ordinary password registration gate or its SMTP path here.
    let settings = registration_settings(panel)?
        .get_many(&[
            "turnstile_enabled",
            "tencent_captcha_enabled",
            "aliyun_captcha_enabled",
        ])
        .await
        .map_err(|_| unavailable())?;
    if let Some(error) = registration_captcha_error(&settings) {
        return Err(error);
    }
    let deny = |status| {
        let mut reply = outcome(status);
        oauth_logout::clear_pending(&mut reply, secure);
        reply
    };
    let token = oauth_logout::pending_session(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::NotFound))?;
    let browser = oauth_logout::pending_browser(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::BrowserMismatch))?;
    match panel
        .store
        .inspect_pending_registration(&token, &browser)
        .await
        .map_err(|_| deny(PendingExchange::Unavailable))?
    {
        PendingExchange::InvalidRegistration => {
            return Err(outcome(PendingExchange::InvalidRegistration));
        }
        PendingExchange::RegistrationContext => {}
        PendingExchange::Unsupported => return Err(unsupported()),
        status => return Err(deny(status)),
    }
    let mock = mock.ok_or_else(unsupported)?;
    let receipt = mock.receipt(&token).ok_or_else(unsupported)?;
    match panel
        .store
        .select_linuxdo_fixture_account(receipt, &token, &browser, &email, |r, n, a| {
            projection(r, n, a).is_some()
        })
        .await
    {
        Ok((next, mut fields)) => {
            mock.advance_choice(&token, receipt, next)
                .ok_or_else(unavailable)?;
            fields["auth_result"] = "pending_session".into();
            fields["provider"] = "linuxdo".into();
            fields["intent"] = "login".into();
            Ok(Json(fields).into_response())
        }
        Err(ProfileError::AmbiguousEmail) => Err(failure(
            StatusCode::CONFLICT,
            "USER_EMAIL_CONFLICT",
            "normalized email matched multiple users",
        )),
        Err(ProfileError::Missing) => Err(unsupported()),
        Err(ProfileError::CredentialsChanged) => {
            // A competing transition or logout may have won during lock wait.
            let current = panel
                .store
                .inspect_pending_registration(&token, &browser)
                .await
                .unwrap_or(PendingExchange::Unavailable);
            Err(match current {
                PendingExchange::InvalidRegistration => outcome(current),
                PendingExchange::RegistrationContext => deny(PendingExchange::NotFound),
                PendingExchange::Unsupported => unsupported(),
                other => deny(other),
            })
        }
        Err(_) => Err(unavailable()),
    }
}

pub(crate) async fn send(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let mock = state
        .linuxdo_mock
        .as_ref()
        .filter(|_| state.config.linuxdo_connect.local_pending_fixture);
    let mut response = match state.panel.as_ref() {
        Some(panel) => handle(panel, mock, request).await.unwrap_or_else(|e| e),
        None => unavailable(),
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
