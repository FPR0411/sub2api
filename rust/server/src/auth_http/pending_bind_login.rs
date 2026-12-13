//! Bind-login preflight with rollback-only adoption in the disposable fixture. Neither a browser nor an account suggestion
//! authorizes a binding, a password login, or a second-factor challenge.
use super::{
    AppState, Panel, bad_request, bounded_body, clock, peer,
    pending_exchange::{outcome, unsupported},
    rate, unavailable, valid_address, valid_email,
};
use crate::panel::{bind_cookie, linuxdo_exchange::MockExchange, oauth_logout};
use axum::{
    extract::{Request, State},
    http::{HeaderValue, header::CACHE_CONTROL},
    response::Response,
};
use std::sync::Arc;
use sub2api_store::{
    identity::{Identity, IdentityError},
    profile::{LinuxDoFixtureChoice, LinuxDoFixtureReceipt, PendingExchange},
};
use zeroize::Zeroizing;

// Go decodes field names case-insensitively, ignores unknown fields and
// leaves a previous string unchanged on null. Login has no signup minimum.
struct LoginFields {
    choice: LinuxDoFixtureChoice,
    email: String,
    password: Zeroizing<String>,
}
struct Credentials;
impl<'de> serde::de::Visitor<'de> for Credentials {
    type Value = LoginFields;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a pending login request")
    }
    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<LoginFields, M::Error> {
        let mut choice = LinuxDoFixtureChoice::default();
        let mut email = String::new();
        let mut password = Zeroizing::new(String::new());
        while let Some(key) = map.next_key::<String>()? {
            match key.to_ascii_lowercase().as_str() {
                "email" => {
                    if let Some(value) = map.next_value()? {
                        email = value;
                    }
                }
                "password" => {
                    if let Some(value) = map.next_value()? {
                        password = Zeroizing::new(value);
                    }
                }
                "adopt_avatar" => {
                    choice.adopt_avatar = map.next_value::<Option<bool>>()?.unwrap_or_default()
                }
                "adopt_display_name" => {
                    choice.adopt_name = map.next_value::<Option<bool>>()?.unwrap_or_default()
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        if password.is_empty() || !valid_email(&email) || !valid_address(&email) {
            return Err(serde::de::Error::custom("invalid pending login fields"));
        }
        Ok(LoginFields {
            choice,
            email: email.to_ascii_lowercase(),
            password,
        })
    }
}
fn validate(bytes: &[u8]) -> Result<LoginFields, Response> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    serde::Deserializer::deserialize_map(&mut json, Credentials)
        .and_then(|fields| json.end().map(|()| fields))
        .map_err(|_| bad_request("Invalid request: invalid pending login fields"))
}

// Only called after validating the issuing choice. The general identity
// repository detects normalized ambiguity. Reject a noncanonical stored
// address too; the request alone cannot designate an arbitrary panel user.
async fn lookup(panel: &Panel, email: &str) -> Result<Identity, Response> {
    match panel.store.identity_by_email(email).await {
        Ok(user) if user.email == email && user.id > 0 => Ok(user),
        Ok(_) | Err(IdentityError::Missing) => Err(super::invalid_credentials()),
        Err(_) => Err(unavailable()),
    }
}

struct Choice<'a> {
    receipt: LinuxDoFixtureReceipt,
    token: &'a str,
    browser: &'a str,
    secure: bool,
}
impl Choice<'_> {
    async fn inspect(&self, panel: &Panel) -> Result<(), Response> {
        let result = panel
            .store
            .inspect_linuxdo_login(self.receipt, self.token, self.browser)
            .await;
        match result {
            Ok(PendingExchange::AccountChoice { .. }) => Ok(()),
            Ok(PendingExchange::Unsupported) => Err(unsupported()),
            Ok(
                reason @ (PendingExchange::NotFound
                | PendingExchange::Expired
                | PendingExchange::BrowserMismatch
                | PendingExchange::Consumed),
            ) => {
                let mut response = outcome(reason);
                oauth_logout::clear_pending(&mut response, self.secure);
                Err(response)
            }
            _ => Err(unavailable()),
        }
    }
    async fn check(&self, panel: &Panel, input: LoginFields) -> Result<Response, Response> {
        self.inspect(panel).await?;
        let user = lookup(panel, &input.email).await?;
        // ValidatePasswordCredentials checks activity BEFORE bcrypt, unlike
        // ordinary password login. No database lease spans password work.
        if user.status != "active" {
            return Err(outcome(PendingExchange::LoginInactive));
        }
        let verified = panel
            .passwords
            .verify(
                input.password.as_bytes(),
                user.password_hash.expose_secret(),
            )
            .await;
        drop(input.password);
        let valid = match verified {
            Ok(valid) => valid,
            // Go CheckPassword treats a malformed bcrypt hash as a mismatch.
            // Admission, input, cost and worker errors remain unavailable.
            Err(sub2api_auth::password::PasswordError::MalformedHash) => false,
            Err(_) => return Err(unavailable()),
        };
        // A read-only snapshot is not a capability to bind. A later write
        // will need its own lock and a fresh check of both identities.
        self.inspect(panel).await?;
        if !valid {
            return Err(super::invalid_credentials());
        }
        let current = lookup(panel, &input.email).await?;
        if user.id != current.id
            || user.password_hash.expose_secret() != current.password_hash.expose_secret()
        {
            return Err(super::invalid_credentials());
        }
        if current.status != "active" {
            return Err(outcome(PendingExchange::LoginInactive));
        }
        if !self.receipt.permits_choice_user(current.id) {
            return Err(super::failure(
                axum::http::StatusCode::CONFLICT,
                "PENDING_AUTH_TARGET_USER_MISMATCH",
                "pending oauth session must be completed by the targeted user",
            ));
        }
        // Backend mode is checked under the settings lock, not from an
        // earlier settings snapshot that could change while waiting.
        match panel
            .store
            .preview_linuxdo_fixture_bind_login(
                self.receipt,
                self.token,
                self.browser,
                &user,
                input.choice,
            )
            .await
        {
            Ok(PendingExchange::LoginAdminOnly) => Err(outcome(PendingExchange::LoginAdminOnly)),
            Ok(PendingExchange::Unsupported)
            | Err(
                sub2api_store::profile::ProfileError::Missing
                | sub2api_store::profile::ProfileError::IdentityConflict,
            ) => Ok(unsupported()),
            Err(sub2api_store::profile::ProfileError::CredentialsChanged) => {
                // Classify only a confirmed rollback. Never retry a transaction
                // or reuse a pre-wait password verdict as a successful result.
                self.inspect(panel).await?;
                let latest = lookup(panel, &input.email).await?;
                if latest.id == user.id && latest.status != "active" {
                    return Err(outcome(PendingExchange::LoginInactive));
                }
                Err(super::invalid_credentials())
            }
            _ => Err(unavailable()),
        }
    }
}

async fn preflight(
    panel: &Panel,
    fixture: Option<&MockExchange>,
    request: Request,
) -> Result<Response, Response> {
    rate(
        &panel.auth_state,
        "oauth-pending-bind-login",
        &peer(&request),
        10,
        clock()?,
    )?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    let input = validate(&bounded_body(body).await?)?;
    // Ordinary requests retain neither credentials nor a password hold.
    let candidate = fixture
        .filter(|_| super::fixture_address(&input.email))
        .map(|mock| (mock, input));
    let deny = |status| {
        let mut response = outcome(status);
        oauth_logout::clear_pending(&mut response, secure);
        response
    };
    let token = oauth_logout::pending_session(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::NotFound))?;
    let browser = oauth_logout::pending_browser(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::BrowserMismatch))?;
    match panel.store.inspect_pending_browser(&token, &browser).await {
        Ok(PendingExchange::BrowserContext) => (),
        Ok(
            reason @ (PendingExchange::NotFound
            | PendingExchange::BrowserMismatch
            | PendingExchange::Expired
            | PendingExchange::Consumed),
        ) => return Err(deny(reason)),
        _ => return Err(deny(PendingExchange::Unavailable)),
    }
    let (mock, input) = candidate.ok_or_else(unsupported)?;
    let receipt = mock
        .receipt(&token)
        .filter(LinuxDoFixtureReceipt::is_choice)
        .ok_or_else(unsupported)?;
    Choice {
        receipt,
        token: &token,
        browser: &browser,
        secure,
    }
    .check(panel, input)
    .await
}

pub(crate) async fn bind_login(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let fixture = state
        .linuxdo_mock
        .as_ref()
        .filter(|_| state.config.linuxdo_connect.local_bind_login_fixture);
    let mut response = match state.panel.as_ref() {
        Some(panel) => preflight(panel, fixture, request)
            .await
            .unwrap_or_else(|e| e),
        None => unavailable(),
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[test]
fn bind_login_fields_accept_nullable_decisions_but_not_invalid_known_types() {
    for input in [
        r#"{"EMAIL":"a@example.invalid","email":null,"password":" ","Password":null,"adopt_avatar":null}"#,
        r#"{"email":"a@example.invalid","password":"x","adopt_display_name":true,"adopt_avatar":false,"verify_code":42}"#,
    ] {
        assert!(validate(input.as_bytes()).is_ok());
    }
    for input in [
        r#"{"email":"a@example.invalid","password":"x","PASSWORD":""}"#,
        r#"{"email":"a@example.invalid","password":"x","Adopt_Avatar":0,"adopt_avatar":true}"#,
        r#"{"email":"a@example.invalid","password":"x","adopt_display_name":{}}"#,
        r#"{"email":"a@example.invalid","password":"x"} {}"#,
    ] {
        assert!(validate(input.as_bytes()).is_err());
    }
}

#[test]
fn new_choice_preserves_independent_flags_and_null_reset() {
    for (extra, name, avatar) in [
        ("", false, false),
        (r#", "adopt_display_name":true"#, true, false),
        (r#", "adopt_avatar":true"#, false, true),
        (
            r#", "ADOPT_AVATAR":true,"Adopt_Display_Name":true"#,
            true,
            true,
        ),
        (
            r#", "adopt_avatar":true,"ADOPT_AVATAR":null,"adopt_display_name":false"#,
            false,
            false,
        ),
    ] {
        let text = format!(r#"{{"email":"a@example.invalid","password":"x"{extra}}}"#);
        let fields = validate(text.as_bytes()).unwrap();
        assert_eq!(
            (fields.choice.adopt_name, fields.choice.adopt_avatar),
            (name, avatar)
        );
    }
}
