//! Only the isolated signup fixture may complete a new account after mailbox proof.
use super::{
    AppState, Panel, bad_request, bounded_body, clock, failure, peer,
    pending_bind_login::PendingRoute,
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
use sub2api_store::profile::{PendingAccountAction as Action, PendingExchange, ProfileError};
use zeroize::Zeroizing;

// Validate every known field, including ignored legacy tokens. Like Go,
// strings accept null without changing their previous value. No proof from
// the body can replace either HttpOnly cookie.
#[derive(Default)]
struct CreationFields {
    password: Zeroizing<String>,
    affiliate: Zeroizing<String>,
    choice: sub2api_store::profile::LinuxDoFixtureChoice,
}
struct Submission {
    creation: CreationFields,
    email: String,
    code: Zeroizing<String>,
    invitation: Zeroizing<String>,
}
struct Recipient(Action);
impl<'de> serde::de::Visitor<'de> for Recipient {
    type Value = Submission;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a pending account request")
    }
    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Submission, M::Error> {
        let mut email = String::new();
        let mut code = Zeroizing::new(String::new());
        let mut invitation = Zeroizing::new(String::new());
        // A choice is never a password check.
        let create = self.0 == Action::CreateAccount;
        let mut creation = CreationFields::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.to_ascii_lowercase().as_str() {
                "email" => {
                    if let Some(value) = map.next_value()? {
                        email = value
                    }
                }
                "password" if create => {
                    if let Some(value) = map.next_value::<Option<String>>()? {
                        creation.password = Zeroizing::new(value);
                    }
                }
                "adopt_display_name" if create => {
                    creation.choice.adopt_name =
                        map.next_value::<Option<bool>>()?.unwrap_or_default();
                }
                "adopt_avatar" if create => {
                    creation.choice.adopt_avatar =
                        map.next_value::<Option<bool>>()?.unwrap_or_default();
                }
                "verify_code" if create => {
                    if let Some(value) = map.next_value::<Option<String>>()? {
                        code = Zeroizing::new(value);
                    }
                }
                "invitation_code" if create => {
                    if let Some(value) = map.next_value::<Option<String>>()? {
                        invitation = Zeroizing::new(value);
                    }
                }
                "aff_code" if create => {
                    if let Some(value) = map.next_value::<Option<String>>()? {
                        creation.affiliate = Zeroizing::new(value);
                    }
                }
                "pending_auth_token" | "pending_oauth_token" if !create => {
                    drop(Zeroizing::new(map.next_value::<Option<String>>()?));
                }
                "turnstile_token" | "tencent_captcha_ticket" | "tencent_captcha_randstr" => {
                    drop(Zeroizing::new(map.next_value::<Option<String>>()?));
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        if create && creation.password.chars().count() < 6 {
            return Err(serde::de::Error::custom("password requires six characters"));
        }
        Ok(Submission {
            creation,
            email,
            code,
            invitation,
        })
    }
}
fn recipient(bytes: &[u8], action: Action) -> Result<Submission, Response> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let mut input = serde::Deserializer::deserialize_map(&mut json, Recipient(action))
        .and_then(|value| json.end().map(|_| value))
        .map_err(|_| {
            bad_request(match action {
                Action::SendCode => "Invalid request: malformed JSON body",
                Action::CreateAccount => "Invalid request: invalid pending account fields",
            })
        })?;
    if !valid_email(&input.email) || !valid_address(&input.email) {
        return Err(bad_request("Invalid request: a valid email is required"));
    }
    input.email.make_ascii_lowercase();
    Ok(input)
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

async fn check_new_account(
    panel: &Panel,
    email: &str,
    capture: Option<SocketAddr>,
) -> Result<(), Response> {
    // Only a new mailbox reaches these gates.
    let settings = registration_settings(panel)?
        .get_many(&["backend_mode_enabled"])
        .await
        .map_err(|_| unavailable())?;
    if settings.get("backend_mode_enabled") == Some("true") {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "BACKEND_MODE_ADMIN_ONLY",
            "Backend mode is active. Only admin login is allowed.",
        ));
    }
    check_captcha(panel).await?;
    // Only an explicitly pinned test listener enables proof preflight. A
    // normal pending fixture must not touch the shared mailbox cache.
    capture.ok_or_else(unsupported)?;
    check_signup_open(panel, email).await
}

async fn check_signup_open(panel: &Panel, email: &str) -> Result<(), Response> {
    let policy = registration_settings(panel)?
        .get_many(&["registration_enabled"])
        .await
        .map_err(|_| unavailable())?;
    super::check_registration_open(&policy, email)
}

fn reserve_proof<'a>(
    panel: &'a Panel,
    email: &str,
    code: &str,
) -> Result<crate::email_verification::MailboxProof<'a>, Response> {
    let code = code.trim();
    if code.is_empty() {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "EMAIL_VERIFY_REQUIRED",
            "email verification is required",
        ));
    }
    panel
        .email_verification
        .reserve_mailbox(email, code, clock()?)
        .map_err(email_error)
}

async fn handle(
    panel: &Panel,
    mock: Option<&MockExchange>,
    capture: Option<SocketAddr>,
    signup_enabled: bool,
    action: Action,
    route: PendingRoute,
    request: Request,
) -> Result<Response, Response> {
    let (key, limit) = match action {
        Action::SendCode => ("oauth-pending-send-verify-code", 5),
        Action::CreateAccount => match route {
            PendingRoute::Generic => ("oauth-pending-create-account", 10),
            PendingRoute::LinuxDo => ("oauth-linuxdo-create-account", 10),
            PendingRoute::WeChat => ("oauth-wechat-create-account", 10),
            PendingRoute::Oidc => ("oauth-oidc-create-account", 10),
            PendingRoute::DingTalk => ("oauth-dingtalk-create-account", 10),
        },
    };
    let addr = peer(&request);
    rate(&panel.auth_state, key, &addr, limit, clock()?)?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    let Submission {
        creation,
        email,
        code,
        invitation,
    } = recipient(&bounded_body(body).await?, action)?;
    // Drop password bytes before I/O unless the in-process switch and the
    // precise address shape accepted by the synthetic login both match.
    let creation =
        (signup_enabled && action == Action::CreateAccount && super::fixture_address(&email))
            .then_some(creation);
    if action == Action::SendCode {
        check_captcha(panel).await?;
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
    let inspect = async || {
        let context = if let Some(provider) = route.provider() {
            panel
                .store
                .inspect_provider_pending_registration(&token, &browser, provider)
                .await
        } else {
            panel
                .store
                .inspect_pending_registration(&token, &browser)
                .await
                .map(Some)
        };
        context
            .map_err(|_| deny(PendingExchange::Unavailable))?
            .ok_or_else(|| bad_request("Pending oauth session provider mismatch"))
    };
    match inspect().await? {
        PendingExchange::InvalidRegistration => {
            return Err(outcome(PendingExchange::InvalidRegistration));
        }
        PendingExchange::RegistrationContext => {}
        PendingExchange::Unsupported => return Err(unsupported()),
        status => return Err(deny(status)),
    }
    let mock = mock.ok_or_else(unsupported)?;
    let receipt = mock.receipt(&token).ok_or_else(unsupported)?;
    if capture.is_some()
        && let Err(reserved) = check_reserved_email(&email)
    {
        // Reserved domains are never looked up in users or the proof cache.
        // Creation rejects disabled registration first; sending does not.
        if action == Action::CreateAccount {
            check_new_account(panel, &email, capture).await?;
        }
        return Err(reserved);
    }
    let resolve = async || {
        let result = panel
            .store
            .select_linuxdo_fixture_account(receipt, &token, &browser, &email, action, |r, n, a| {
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
                let current = inspect().await?;
                Err(match current {
                    PendingExchange::InvalidRegistration => outcome(current),
                    PendingExchange::RegistrationContext => {
                        // The send-code UPDATE can be vetoed by a CAPTCHA
                        // change while the browser session itself is valid.
                        if action == Action::SendCode {
                            check_captcha(panel).await?;
                        }
                        deny(PendingExchange::NotFound)
                    }
                    PendingExchange::Unsupported => unsupported(),
                    other => deny(other),
                })
            }
            Err(_) => Err(unavailable()),
        }
    };
    // A suggestion needs neither new-user approval nor a working mail server.
    if let Some(choice) = resolve().await? {
        return Ok(choice);
    }
    if action == Action::CreateAccount {
        check_new_account(panel, &email, capture).await?;
        // Do not charge a failed attempt against a stale browser or an
        // address that gained an owner during the policy reads.
        if let Some(choice) = resolve().await? {
            return Ok(choice);
        }
        if !receipt.live() {
            return Err(deny(PendingExchange::NotFound));
        }
        // In contrast to password registration, OAuth requires proof before
        // even reporting whether an invitation is needed. A preflight exit
        // releases the hold without spending the delivery.
        let proof = reserve_proof(panel, &email, &code)?;
        let repository = registration_settings(panel)?;
        let settings = repository
            .get_many(&["invitation_code_enabled"])
            .await
            .map_err(|_| unavailable())?;
        let invitation =
            super::registration_invitation(panel, &settings, Some(invitation.trim())).await?;
        if panel
            .store
            .registration_email_exists(&email)
            .await
            .map_err(super::registration_error)?
        {
            // Go retries an exact normalized lookup on ErrEmailExists. A
            // plus alias alone is not a candidate and maps to ErrUserNotFound.
            return resolve()
                .await?
                .ok_or_else(|| failure(StatusCode::NOT_FOUND, "USER_NOT_FOUND", "user not found"));
        }
        let policy = repository
            .get_many(REGISTRATION_ADDRESS_SETTINGS)
            .await
            .map_err(|_| unavailable())?;
        let quota = check_registration_quota(panel, &policy, &email).await?;
        // A verified mailbox does not extend the original pending receipt.
        // Recheck after invitation and quota waits, without retaining a DB
        // transaction across those reads. An exact owner still takes priority.
        if let Some(choice) = resolve().await? {
            return Ok(choice);
        }
        check_new_account(panel, &email, capture).await?;
        let creation = creation.ok_or_else(unsupported)?;
        if !receipt.live() {
            return Err(deny(PendingExchange::NotFound));
        }
        let fingerprint = super::binding(&addr, &parts.headers);
        let pair = signup::Verified {
            receipt,
            token: &token,
            browser: &browser,
            email: &email,
            creation,
            invitation,
            quota,
            proof,
            policy: &policy,
            fingerprint: &fingerprint,
        }
        .commit(panel)
        .await?;
        mock.forget(&token);
        // Go writeOAuthTokenPairResponse has no data envelope or redirect.
        let mut reply = Json(pair).into_response();
        oauth_logout::clear_pending(&mut reply, secure);
        return Ok(reply);
    }
    let smtp = capture_transport(panel, &email, capture.ok_or_else(unsupported)?).await?;
    // Settings reads could have raced another choice or CAPTCHA change.
    if let Some(choice) = resolve().await? {
        return Ok(choice);
    }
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
    respond(&state, Action::SendCode, PendingRoute::Generic, request).await
}

pub(crate) async fn create_account(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(
        &state,
        Action::CreateAccount,
        PendingRoute::Generic,
        request,
    )
    .await
}

pub(crate) async fn linuxdo_create_account(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(
        &state,
        Action::CreateAccount,
        PendingRoute::LinuxDo,
        request,
    )
    .await
}

pub(crate) async fn wechat_create_account(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(&state, Action::CreateAccount, PendingRoute::WeChat, request).await
}

pub(crate) async fn oidc_create_account(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(&state, Action::CreateAccount, PendingRoute::Oidc, request).await
}

pub(crate) async fn dingtalk_create_account(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(
        &state,
        Action::CreateAccount,
        PendingRoute::DingTalk,
        request,
    )
    .await
}

async fn respond(
    state: &AppState,
    action: Action,
    route: PendingRoute,
    request: Request,
) -> Response {
    let mock = state.linuxdo_mock.as_ref().filter(|_| {
        route.allows_linuxdo_fixture() && state.config.linuxdo_connect.local_pending_fixture
    });
    let mut response = match state.panel.as_ref() {
        Some(panel) => handle(
            panel,
            mock,
            state.config.linuxdo_connect.local_mail_capture,
            route.allows_linuxdo_fixture() && state.config.linuxdo_connect.local_signup_fixture,
            action,
            route,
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

#[path = "pending_signup.rs"]
mod signup;
