//! Ordinary requests and preview never commit. Only the separate synthetic
//! completion flag allows a verified choice to use the atomic store operation.
use super::{
    AppState, Panel, bad_request, bounded_body, clock, peer,
    pending_exchange::{outcome, unsupported},
    rate, unavailable, valid_address, valid_email,
};
use crate::panel::{bind_cookie, linuxdo_exchange::MockExchange, oauth_logout};
use axum::{
    extract::{Request, State},
    http::{HeaderValue, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use sub2api_store::{
    identity::{Identity, IdentityError},
    profile::{
        LinuxDoFixtureBindLogin, LinuxDoFixtureChoice, LinuxDoFixtureReceipt, PendingExchange,
        ProfileError,
    },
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
    completion: Option<(&'a MockExchange, String)>,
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
        let result = if let Some((mock, fingerprint)) = &self.completion {
            let request = LinuxDoFixtureBindLogin {
                receipt: self.receipt,
                token: self.token,
                browser: self.browser,
                verified: &user,
                choice: input.choice,
            };
            let committed = panel
                .store
                .complete_linuxdo_fixture_bind_login(
                    request,
                    |owner, bound| {
                        super::reserve_pair(
                            panel,
                            owner,
                            if bound { fingerprint.as_str() } else { "" },
                        )
                    },
                    |(hold, _)| clock().is_ok_and(|now| hold.ready(now)),
                )
                .await;
            match committed {
                Ok(((hold, pair), owner)) => {
                    mock.forget(self.token);
                    if panel.store.record_successful_login(&owner).await.is_err() {
                        eprintln!("Unable to record successful login activity");
                    }
                    let mut response = if clock().is_ok_and(|now| hold.publish(now).is_ok()) {
                        axum::Json(pair).into_response()
                    } else {
                        unavailable()
                    };
                    oauth_logout::clear_pending(&mut response, self.secure);
                    return Ok(response);
                }
                Err(ProfileError::OutcomeUnknown) => {
                    // No replay or publication after an unconfirmed COMMIT.
                    mock.forget(self.token);
                    let mut response = unavailable();
                    oauth_logout::clear_pending(&mut response, self.secure);
                    return Err(response);
                }
                Err(ProfileError::BindSecondFactor) => {
                    return self.challenge(panel, &user, input.choice).await;
                }
                Err(ProfileError::BindAdminOnly) => Ok(PendingExchange::LoginAdminOnly),
                Err(error) => Err(error),
            }
        } else {
            panel
                .store
                .preview_linuxdo_fixture_bind_login(
                    self.receipt,
                    self.token,
                    self.browser,
                    &user,
                    input.choice,
                )
                .await
        };
        match result {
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

// OAuth cookies have Path=/api/v1/auth/oauth. Do not widen that path to
// accommodate login/2fa. Keep the pair in the expiring challenge, and give
// this browser a separate random, non-JS-readable proof for just that URL.
const FACTOR: &str = "oauth_bind_factor";
fn set_factor(response: &mut Response, value: &str, secure: bool) {
    let ttl = if value.is_empty() { 0 } else { 300 };
    let flag = if secure { "; Secure" } else { "" };
    let mut h=HeaderValue::from_str(&format!("{FACTOR}={value}; Path=/api/v1/auth/login/2fa; Max-Age={ttl}; HttpOnly{flag}; SameSite=Strict")).expect("fixed hex continuation");
    h.set_sensitive(true);
    response
        .headers_mut()
        .append(axum::http::header::SET_COOKIE, h);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}
fn digest(value: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(value).into()
}
pub(super) fn factor_cookie(request: &Request) -> Option<[u8; 32]> {
    let mut cookies = bind_cookie::pairs(request.headers()).filter(|(key, _)| *key == FACTOR);
    let (_, raw) = cookies.next()?;
    (cookies.next().is_none() && raw.len() == 64 && raw.iter().all(u8::is_ascii_hexdigit))
        .then(|| digest(raw))
}
pub(crate) struct Continuation {
    receipt: LinuxDoFixtureReceipt,
    token: Zeroizing<String>,
    browser: Zeroizing<String>,
    choice: LinuxDoFixtureChoice,
    secure: bool,
    proof: [u8; 32],
    enrollment: [u8; 32],
    admin: bool,
}
impl Choice<'_> {
    async fn challenge(
        &self,
        panel: &Panel,
        user: &Identity,
        choice: LinuxDoFixtureChoice,
    ) -> Result<Response, Response> {
        let Some((totp, key)) = panel
            .totp_login
            .as_ref()
            .zip(user.totp_secret_encrypted.as_ref())
        else {
            return Err(unsupported());
        };
        if !super::enabled(&super::settings(panel).await?, "totp_enabled") {
            return Err(unsupported());
        }
        let proof = Zeroizing::new(crate::refresh::random_hex::<32>().map_err(|_| unavailable())?);
        let pending = Continuation {
            receipt: self.receipt,
            token: Zeroizing::new(self.token.to_owned()),
            browser: Zeroizing::new(self.browser.to_owned()),
            choice,
            secure: self.secure,
            proof: digest(proof.as_bytes()),
            enrollment: digest(key.expose_secret().as_bytes()),
            admin: user.role == "admin",
        };
        let version =
            super::derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
        let temp = totp
            .issue_for(user.id, version, clock()?, Some(Arc::new(pending)))
            .map_err(|_| unavailable())?;
        let mut response = super::success(
            serde_json::json!({"requires_2fa":true,"temp_token":temp,"user_email_masked":super::masked_email(&user.email)}),
        );
        set_factor(&mut response, &proof, self.secure);
        Ok(response)
    }
}
impl Continuation {
    pub(super) fn matches(
        &self,
        state: &AppState,
        user: &Identity,
        proof: Option<[u8; 32]>,
        secure: bool,
    ) -> bool {
        use subtle::ConstantTimeEq;
        state.config.linuxdo_connect.local_bind_completion_fixture
            && self.secure == secure
            && self.admin == (user.role == "admin")
            && proof.is_some_and(|p| bool::from(p.ct_eq(&self.proof)))
            && user
                .totp_secret_encrypted
                .as_ref()
                .is_some_and(|key| digest(key.expose_secret().as_bytes()) == self.enrollment)
            && state
                .linuxdo_mock
                .as_ref()
                .and_then(|mock| mock.receipt(&self.token))
                == Some(self.receipt)
    }
    pub(super) async fn finish(
        &self,
        state: &AppState,
        panel: &Panel,
        user: &Identity,
        fingerprint: &str,
        expires: u64,
    ) -> Response {
        let Some(mock) = state.linuxdo_mock.as_ref() else {
            return unavailable();
        };
        let input = LinuxDoFixtureBindLogin {
            receipt: self.receipt,
            token: &self.token,
            browser: &self.browser,
            verified: user,
            choice: self.choice,
        };
        let result = panel
            .store
            .complete_linuxdo_fixture_bind_after_totp(
                input,
                |owner, bound| {
                    let (hold, mut pair) = super::reserve_verified_pair(
                        panel,
                        owner,
                        if bound { fingerprint } else { "" },
                        true,
                    )?;
                    pair["user"] = super::user_dto(owner).ok()?;
                    Some((hold, pair))
                },
                |(hold, _)| clock().is_ok_and(|now| now < expires && hold.ready(now)),
            )
            .await;
        let (mut response, clear) = match result {
            Ok(((hold, pair), owner)) => {
                if panel.store.record_successful_login(&owner).await.is_err() {
                    eprintln!("Unable to record successful login activity");
                }
                let response = if clock().is_ok_and(|now| hold.publish(now).is_ok()) {
                    super::success(pair)
                } else {
                    unavailable()
                };
                (response, true)
            }
            Err(ProfileError::OutcomeUnknown) => (unavailable(), true),
            Err(ProfileError::BindAdminOnly) => (outcome(PendingExchange::LoginAdminOnly), false),
            Err(
                ProfileError::CredentialsChanged
                | ProfileError::IdentityConflict
                | ProfileError::Missing,
            ) => (
                super::challenge_error(super::ChallengeError::Invalid),
                false,
            ),
            Err(_) => (unavailable(), false),
        };
        if clear {
            mock.forget(&self.token);
            oauth_logout::clear_pending(&mut response, self.secure);
        }
        set_factor(&mut response, "", self.secure);
        response
    }
}

// The router, not JSON or a cookie, selects this policy. The generic pending
// route still requires a matching LinuxDo fixture receipt before any write.
#[derive(Clone, Copy)]
pub(super) enum PendingRoute {
    Generic,
    LinuxDo,
    WeChat,
    Oidc,
    DingTalk,
}

impl PendingRoute {
    pub(super) fn provider(self) -> Option<&'static str> {
        match self {
            Self::Generic => None,
            Self::LinuxDo => Some("linuxdo"),
            Self::WeChat => Some("wechat"),
            Self::Oidc => Some("oidc"),
            Self::DingTalk => Some("dingtalk"),
        }
    }

    pub(super) fn allows_linuxdo_fixture(self) -> bool {
        matches!(self, Self::Generic | Self::LinuxDo)
    }
}

async fn preflight(
    panel: &Panel,
    fixture: Option<&MockExchange>,
    complete: bool,
    route: PendingRoute,
    request: Request,
) -> Result<Response, Response> {
    let addr = peer(&request);
    let (key, limit) = match route {
        PendingRoute::Generic => ("oauth-pending-bind-login", 10),
        PendingRoute::LinuxDo => ("oauth-linuxdo-bind-login", 20),
        PendingRoute::WeChat => ("oauth-wechat-bind-login", 20),
        PendingRoute::Oidc => ("oauth-oidc-bind-login", 20),
        PendingRoute::DingTalk => ("oauth-dingtalk-bind-login", 20),
    };
    rate(&panel.auth_state, key, &addr, limit, clock()?)?;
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
    let context = if let Some(provider) = route.provider() {
        panel
            .store
            .inspect_provider_pending_browser(&token, &browser, provider)
            .await
    } else {
        panel
            .store
            .inspect_pending_browser(&token, &browser)
            .await
            .map(Some)
    };
    let status = context
        .map_err(|_| deny(PendingExchange::Unavailable))?
        .ok_or_else(|| bad_request("Pending oauth session provider mismatch"))?;
    match status {
        PendingExchange::BrowserContext => (),
        reason @ (PendingExchange::NotFound
        | PendingExchange::BrowserMismatch
        | PendingExchange::Expired
        | PendingExchange::Consumed) => return Err(deny(reason)),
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
        completion: complete.then(|| (mock, super::binding(&addr, &parts.headers))),
    }
    .check(panel, input)
    .await
}

pub(crate) async fn bind_login(State(state): State<Arc<AppState>>, request: Request) -> Response {
    respond(&state, request, PendingRoute::Generic).await
}

pub(crate) async fn linuxdo_bind_login(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(&state, request, PendingRoute::LinuxDo).await
}

pub(crate) async fn wechat_bind_login(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(&state, request, PendingRoute::WeChat).await
}

pub(crate) async fn oidc_bind_login(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(&state, request, PendingRoute::Oidc).await
}

pub(crate) async fn dingtalk_bind_login(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    respond(&state, request, PendingRoute::DingTalk).await
}

async fn respond(state: &AppState, request: Request, route: PendingRoute) -> Response {
    let fixture = state.linuxdo_mock.as_ref().filter(|_| {
        route.allows_linuxdo_fixture() && state.config.linuxdo_connect.local_bind_login_fixture
    });
    let mut response = match state.panel.as_ref() {
        Some(panel) => preflight(
            panel,
            fixture,
            state.config.linuxdo_connect.local_bind_completion_fixture,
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
