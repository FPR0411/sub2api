//! A submitted mailbox can change the next screen, never confirm ownership.
use super::{
    AppState, Panel, bad_request, bounded_body, clock, failure, peer,
    pending_exchange::{outcome, projection, unsupported},
    rate, registration_captcha_error, registration_settings, unavailable, valid_address,
    valid_email,
};
use super::{
    REGISTRATION_ADDRESS_SETTINGS, SMTP_KEYS, Smtp, check_registration_quota, check_reserved_email,
    email_error, verification_sent,
};
use crate::panel::{bind_cookie, linuxdo_exchange::MockExchange, oauth_logout};
use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use std::{net::SocketAddr, sync::Arc};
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

async fn check_captcha(panel: &Panel) -> Result<(), Response> {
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
    Ok(())
}

async fn capture_transport(
    panel: &Panel,
    email: &str,
    capture: SocketAddr,
) -> Result<Smtp, Response> {
    let repository = registration_settings(panel)?;
    let policy = repository
        .get_many(REGISTRATION_ADDRESS_SETTINGS)
        .await
        .map_err(|_| unavailable())?;
    check_registration_quota(panel, &policy, email).await?;
    let smtp = repository
        .get_many(SMTP_KEYS)
        .await
        .map_err(|_| unavailable())?;
    Smtp::for_capture(&smtp, capture).map_err(email_error)
}

async fn handle(
    panel: &Panel,
    mock: Option<&MockExchange>,
    capture: Option<SocketAddr>,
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
    check_captcha(panel).await?;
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
    if capture.is_some() {
        check_reserved_email(&email)?;
    }
    let resolve = async || {
        let result = panel
            .store
            .select_linuxdo_fixture_account(receipt, &token, &browser, &email, |r, n, a| {
                projection(r, n, a).is_some()
            })
            .await;
        match result {
            Ok(None) => Ok(None),
            Ok(Some((next, mut fields))) => {
                mock.advance_choice(&token, receipt, next)
                    .ok_or_else(unavailable)?;
                fields["auth_result"] = "pending_session".into();
                fields["provider"] = "linuxdo".into();
                fields["intent"] = "login".into();
                Ok(Some(Json(fields).into_response()))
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
    };
    // An existing account does not need SMTP or signup quota. Recheck the
    // receipt and candidate after reading mail settings before any delivery.
    if let Some(choice) = resolve().await? {
        return Ok(choice);
    }
    let smtp = capture_transport(panel, &email, capture.ok_or_else(unsupported)?).await?;
    if let Some(choice) = resolve().await? {
        return Ok(choice);
    }
    // Either lookup could have waited for the pending row while an operator
    // enabled CAPTCHA. Neither the settings read nor SMTP holds a row lock.
    check_captcha(panel).await?;
    if !receipt.live() {
        return Err(deny(PendingExchange::NotFound));
    }
    panel
        .email_verification
        .send_mailbox(smtp, &email, clock()?)
        .await
        .map_err(email_error)?;
    Ok(verification_sent())
}

pub(crate) async fn send(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let mock = state
        .linuxdo_mock
        .as_ref()
        .filter(|_| state.config.linuxdo_connect.local_pending_fixture);
    let mut response = match state.panel.as_ref() {
        Some(panel) => handle(
            panel,
            mock,
            state.config.linuxdo_connect.local_mail_capture,
            request,
        )
        .await
        .unwrap_or_else(|e| e),
        None => unavailable(),
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
