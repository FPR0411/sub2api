//! Real database/password login with explicitly process-local refresh sessions.
//! This transport is experimental: auth state is process-local.
pub(super) mod ceremony;
mod ceremony_codec;
pub(super) mod email_binding;
pub(super) mod pending_bind_login;
pub(super) mod pending_complete;
pub(super) mod pending_exchange;
pub(super) mod pending_verify;

use crate::{
    AppState,
    email_verification::{COOLDOWN, SMTP_KEYS, Smtp, email_error, valid_address},
    panel::Panel,
    refresh::{AuthState, SessionError},
    totp_login::ChallengeError,
};
use axum::{
    Json,
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use sub2api_auth::{access_claims, derived_token_version, session_binding_hash, sign_hs256};
use sub2api_store::{
    identity::{Identity, IdentityError},
    profile::ProfileExtras,
    registration::{
        DomainQuota, Invitation, InvitationStatus, PasswordRegistration, PromoStatus,
        RegistrationError,
    },
    settings::{SettingsLimits, SettingsRepository, SettingsValues},
};
const BODY_LIMIT: usize = 16 * 1024;
const ACCESS_SECONDS: i64 = 24 * 3600;
const SETTINGS: &[&str] = &[
    "turnstile_enabled",
    "tencent_captcha_enabled",
    "aliyun_captcha_enabled",
    "totp_enabled",
    "backend_mode_enabled",
    "session_binding_enabled",
];
pub(super) fn failure(status: StatusCode, reason: &'static str, message: &'static str) -> Response {
    (
        status,
        Json(json!({"code":status.as_u16(),"reason":reason,"message":message})),
    )
        .into_response()
}
fn unavailable() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "SERVICE_UNAVAILABLE",
        "service temporarily unavailable",
    )
}
fn invalid_credentials() -> Response {
    failure(
        StatusCode::UNAUTHORIZED,
        "INVALID_CREDENTIALS",
        "invalid email or password",
    )
}
pub(super) fn success(data: Value) -> Response {
    Json(json!({"code":0,"message":"success","data":data})).into_response()
}
fn bad_request(message: &'static str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"code":400,"message":message})),
    )
        .into_response()
}
pub(super) fn clock() -> Result<u64, Response> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| unavailable())
}
fn peer(request: &Request) -> String {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_string())
        .unwrap_or_default()
}
fn binding(peer: &str, headers: &HeaderMap) -> String {
    let agent = crate::panel::user_agent(headers);
    session_binding_hash(peer, &agent)
}
fn rate(state: &AuthState, kind: &str, peer: &str, limit: usize, now: u64) -> Result<(), Response> {
    if state.allow(kind, peer, limit, now) {
        return Ok(());
    }
    let mut response = (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error":"rate limit exceeded","message":"Too many requests, please try again later"}))).into_response();
    response
        .headers_mut()
        .insert("retry-after", axum::http::HeaderValue::from_static("60"));
    Err(response)
}
async fn bounded_body(body: axum::body::Body) -> Result<axum::body::Bytes, Response> {
    tokio::time::timeout(Duration::from_secs(2), to_bytes(body, BODY_LIMIT))
        .await
        .map_err(|_| bad_request("Invalid request: body timed out"))?
        .map_err(|_| {
            failure(
                StatusCode::PAYLOAD_TOO_LARGE,
                "REQUEST_TOO_LARGE",
                "request body exceeds limit",
            )
        })
}
// Only POST login starts have a per-provider budget. As in Go, a malformed
// proof body cannot block a start when action captcha is disabled. Otherwise
// the provider gate rejects the request; no unverified proof is trusted.
pub(super) async fn linuxdo_start_post(
    panel: &Panel,
    request: &mut Request,
) -> Result<(), Response> {
    rate(
        &panel.auth_state,
        "oauth-linuxdo-start",
        &peer(request),
        20,
        clock()?,
    )?;
    bounded_body(std::mem::take(request.body_mut())).await?;
    Ok(())
}

pub(super) async fn body<T: for<'de> Deserialize<'de>>(request: Request) -> Result<T, Response> {
    let bytes = bounded_body(request.into_body()).await?;
    serde_json::from_slice(&bytes).map_err(|_| bad_request("Invalid request: malformed JSON body"))
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct LoginRequest {
    email: Option<String>,
    password: Option<String>,
    turnstile_token: Option<String>,
    tencent_captcha_ticket: Option<String>,
    tencent_captcha_randstr: Option<String>,
}
// Mirror the final store guard before spending a password worker slot.
pub(super) fn fixture_address(email: &str) -> bool {
    let Some(local) = email
        .strip_prefix("rust-panel-")
        .and_then(|v| v.strip_suffix("@example.invalid"))
    else {
        return false;
    };
    let mut parts = local.split('-');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn valid_email(email: &str) -> bool {
    // Bounded conservative common-address subset of go-playground/validator's
    // email regex; quoted local-parts and unusual Unicode forms are unsupported.
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.contains('@')
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && !email.chars().any(char::is_whitespace)
        && !email.chars().any(char::is_control)
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain.split('.').all(|s| {
            !s.is_empty()
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
}
async fn settings(panel: &Panel) -> Result<BTreeMap<String, String>, Response> {
    let repo = panel
        .store
        .settings(SettingsLimits::default())
        .map_err(|_| unavailable())?;
    let settings = repo.get_many(SETTINGS).await.map_err(|_| unavailable())?;
    Ok(settings
        .iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect())
}
fn enabled(settings: &BTreeMap<String, String>, key: &str) -> bool {
    settings.get(key).is_some_and(|v| v == "true")
}
fn gates(user: &Identity, settings: &BTreeMap<String, String>) -> Result<(), Response> {
    if user.status != "active" {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "USER_NOT_ACTIVE",
            "user is not active",
        ));
    }
    if enabled(settings, "backend_mode_enabled") && user.role != "admin" {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "BACKEND_MODE_ADMIN_ONLY",
            "Backend mode is active. Only admin login is allowed.",
        ));
    }
    Ok(())
}
fn unavailable_totp() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "TOTP_VERIFY_ERROR",
        "failed to verify totp code",
    )
}
fn token_pair(
    panel: &Panel,
    user: &Identity,
    version: i64,
    bound: &str,
    rotation: Option<&crate::refresh::Rotation<'_>>,
    now: u64,
    totp_verified: bool,
) -> Result<Value, Response> {
    let (refresh, session) = panel
        .auth_state
        .issue(user.id, version, bound, rotation, now, totp_verified)
        .map_err(refresh_error)?;
    let pair = signed_pair(panel, user, &refresh, &session, now);
    if pair.is_err() {
        let _ = panel.auth_state.revoke(&refresh);
    }
    pair
}
/// Prepare an unpublished login in a normal bounded slot. Signing failure or
/// cancellation drops the guard; only the caller with a confirmed commit can
/// publish it. The caller supplies the binding selected under the row lock.
fn reserve_pair<'a>(
    panel: &'a Panel,
    user: &Identity,
    binding: &str,
) -> Option<(crate::refresh::LoginHold<'a>, Value)> {
    reserve_verified_pair(panel, user, binding, false)
}
fn reserve_verified_pair<'a>(
    panel: &'a Panel,
    user: &Identity,
    binding: &str,
    second_factor: bool,
) -> Option<(crate::refresh::LoginHold<'a>, Value)> {
    let now = clock().ok()?;
    let version = derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    let (refresh, hold) = if second_factor {
        panel
            .auth_state
            .reserve_verified_login(user.id, version, binding, now, true)
    } else {
        panel
            .auth_state
            .reserve_login(user.id, version, binding, now)
    }
    .ok()?;
    let pair = signed_pair(panel, user, &refresh, hold.session(), now).ok()?;
    Some((hold, pair))
}
fn signed_pair(
    panel: &Panel,
    user: &Identity,
    refresh: &str,
    session: &crate::refresh::Session,
    now: u64,
) -> Result<Value, Response> {
    let now = i64::try_from(now).map_err(|_| unavailable())?;
    let claims = access_claims(
        user.id,
        &user.email,
        &user.role,
        session.token_version,
        &session.family,
        &session.binding,
        now,
        ACCESS_SECONDS,
    )
    .map_err(|_| unavailable())?;
    let access = sign_hs256(&claims, &panel.secret).map_err(|_| unavailable())?;
    Ok(
        json!({"access_token":access,"refresh_token":refresh,"expires_in":ACCESS_SECONDS,"token_type":"Bearer"}),
    )
}
fn user_dto(user: &Identity) -> Result<Value, Response> {
    let mut value =
        crate::profile::project(user, &ProfileExtras::default(), &BTreeMap::new(), None)
            .map_err(|_| unavailable())?;
    let fields = [
        "id",
        "email",
        "username",
        "role",
        "balance",
        "frozen_balance",
        "concurrency",
        "status",
        "allowed_groups",
        "last_active_at",
        "created_at",
        "updated_at",
        "deleted_at",
        "balance_notify_enabled",
        "balance_notify_threshold_type",
        "balance_notify_threshold",
        "balance_notify_extra_emails",
        "total_recharged",
        "rpm_limit",
    ];
    value
        .as_object_mut()
        .ok_or_else(unavailable)?
        .retain(|k, _| fields.contains(&k.as_str()));
    Ok(value)
}
pub(super) async fn login(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let peer = peer(&request);
    let bound = binding(&peer, request.headers());
    let now = match clock() {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(panel) = state.panel.as_ref()
        && let Err(e) = rate(&panel.auth_state, "auth-login", &peer, 20, now)
    {
        return e;
    }
    let req: LoginRequest = match body(request).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let email = req.email.unwrap_or_default();
    let password = req.password.unwrap_or_default();
    if !valid_email(&email) || password.is_empty() {
        return bad_request(
            "Invalid request: email and password are required and email must be valid",
        );
    }
    // Parse supported proof fields but never treat a client proof as verification.
    let _proof = (
        req.turnstile_token,
        req.tencent_captcha_ticket,
        req.tencent_captcha_randstr,
    );
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    let settings = match settings(panel).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    if [
        "turnstile_enabled",
        "tencent_captcha_enabled",
        "aliyun_captcha_enabled",
    ]
    .iter()
    .any(|k| enabled(&settings, k))
    {
        return failure(
            StatusCode::NOT_IMPLEMENTED,
            "CAPTCHA_UNSUPPORTED",
            "captcha verification is unsupported in this build",
        );
    }
    let user = match panel.store.identity_by_email(&email).await {
        Ok(v) => v,
        Err(IdentityError::Missing) => return invalid_credentials(),
        Err(_) => return unavailable(),
    };
    match panel
        .passwords
        .verify(password.as_bytes(), user.password_hash.expose_secret())
        .await
    {
        Ok(true) => (),
        Ok(false) => return invalid_credentials(),
        Err(_) => return unavailable(),
    }
    if let Err(e) = gates(&user, &settings) {
        return e;
    }
    let version = derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    if user.totp_enabled && enabled(&settings, "totp_enabled") {
        let Some(totp) = &panel.totp_login else {
            return unavailable_totp();
        };
        let Ok(token) = totp.issue(user.id, version, now) else {
            return unavailable_totp();
        };
        return success(
            json!({"requires_2fa":true,"temp_token":token,"user_email_masked":masked_email(&user.email)}),
        );
    }
    login_response(panel, &user, version, &bound, &settings, now, false).await
}

async fn login_response(
    panel: &Panel,
    user: &Identity,
    version: i64,
    binding: &str,
    settings: &BTreeMap<String, String>,
    now: u64,
    totp_verified: bool,
) -> Response {
    let user_json = match user_dto(user) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let bound = if enabled(settings, "session_binding_enabled") {
        binding
    } else {
        ""
    };
    if panel.store.record_successful_login(user).await.is_err() {
        eprintln!("Unable to record successful login activity");
    }
    match token_pair(panel, user, version, bound, None, now, totp_verified) {
        Ok(mut pair) => {
            pair["user"] = user_json;
            success(pair)
        }
        Err(e) => e,
    }
}
fn masked_email(email: &str) -> String {
    if email.len() < 3 {
        return "***".into();
    }
    let show_byte = |b: u8| {
        if b.is_ascii() {
            char::from(b)
        } else {
            '\u{fffd}'
        }
    };
    let first = show_byte(email.as_bytes()[0]);
    let Some((local, domain)) = email.split_once('@').filter(|(local, _)| !local.is_empty()) else {
        return format!("{first}***");
    };
    if local.len() <= 2 {
        format!("{first}***@{domain}")
    } else {
        let last = show_byte(local.as_bytes()[local.len() - 1]);
        format!("{first}***{last}@{domain}")
    }
}

#[derive(Deserialize)]
struct LoginTotpRequest {
    temp_token: String,
    totp_code: String,
}

pub(super) fn challenge_error(error: ChallengeError) -> Response {
    match error {
        ChallengeError::Invalid => bad_request("Invalid or expired 2FA session"),
        ChallengeError::WrongCode => failure(
            StatusCode::BAD_REQUEST,
            "TOTP_INVALID_CODE",
            "invalid totp code",
        ),
        ChallengeError::TooManyAttempts => failure(
            StatusCode::TOO_MANY_REQUESTS,
            "TOTP_TOO_MANY_ATTEMPTS",
            "too many verification attempts, please try again later",
        ),
        ChallengeError::Unavailable => unavailable_totp(),
    }
}

pub(super) async fn login_totp(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let peer = peer(&request);
    let bound = binding(&peer, request.headers());
    let now = match clock() {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    if let Err(response) = rate(&panel.auth_state, "auth-login-2fa", &peer, 20, now) {
        return response;
    }
    let proof = pending_bind_login::factor_cookie(&request);
    let secure = crate::panel::bind_cookie::secure(&request);
    let req: LoginTotpRequest = match body(request).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    if req.temp_token.is_empty() || req.totp_code.chars().count() != 6 {
        return bad_request(
            "Invalid request: temp_token and a six-character totp_code are required",
        );
    }
    let Some(totp) = &panel.totp_login else {
        return challenge_error(ChallengeError::Invalid);
    };
    let challenge = match totp.lookup(&req.temp_token, now) {
        Ok(challenge) => challenge,
        Err(error) => return challenge_error(error),
    };
    let settings = match settings(panel).await {
        Ok(settings) => settings,
        Err(response) => return response,
    };
    let user = match panel.store.identity_by_id(challenge.user_id).await {
        Ok(user) => user,
        Err(IdentityError::Missing) => return challenge_error(ChallengeError::Invalid),
        Err(_) => return unavailable_totp(),
    };
    if let Err(response) = gates(&user, &settings) {
        return response;
    }
    let version = derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    if version != challenge.version || !enabled(&settings, "totp_enabled") {
        return challenge_error(ChallengeError::Invalid);
    }
    let Some(encrypted) = user
        .totp_secret_encrypted
        .as_ref()
        .filter(|_| user.totp_enabled)
    else {
        return failure(
            StatusCode::BAD_REQUEST,
            "TOTP_NOT_SETUP",
            "totp is not set up for this account",
        );
    };
    let now = match clock() {
        Ok(value) => value,
        Err(response) => return response,
    };
    if challenge
        .pending
        .as_ref()
        .is_some_and(|p| !p.matches(&state, &user, proof, secure))
    {
        return challenge_error(ChallengeError::Invalid);
    }
    let valid = match totp.verify(encrypted.expose_secret(), &req.totp_code, now) {
        Ok(valid) => valid,
        Err(_) => {
            return failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TOTP_VERIFY_ERROR",
                "failed to verify totp code",
            );
        }
    };
    if let Err(error) = totp.finish(&req.temp_token, now, valid) {
        return challenge_error(error);
    }
    if let Some(pending) = challenge.pending {
        return pending
            .finish(&state, panel, &user, &bound, challenge.expires_at)
            .await;
    }
    login_response(panel, &user, version, &bound, &settings, now, true).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RefreshRequest {
    refresh_token: Option<String>,
}
fn refresh_error(error: SessionError) -> Response {
    match error {
        SessionError::Invalid => failure(
            StatusCode::UNAUTHORIZED,
            "REFRESH_TOKEN_INVALID",
            "invalid refresh token",
        ),
        SessionError::Expired => failure(
            StatusCode::UNAUTHORIZED,
            "REFRESH_TOKEN_EXPIRED",
            "refresh token has expired",
        ),
        SessionError::Capacity | SessionError::Unavailable => unavailable(),
    }
}
pub(super) async fn refresh(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let peer = peer(&request);
    let bound = binding(&peer, request.headers());
    let now = match clock() {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(panel) = state.panel.as_ref()
        && let Err(e) = rate(&panel.auth_state, "refresh-token", &peer, 30, now)
    {
        return e;
    }
    let req: RefreshRequest = match body(request).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let token = req.refresh_token.unwrap_or_default();
    if token.is_empty() {
        return bad_request("Invalid request: refresh_token is required");
    }
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    let rotation = match panel.auth_state.consume(&token, now) {
        Ok(v) => v,
        Err(e) => return refresh_error(e),
    };
    let session = &rotation.session;
    let user = match panel.store.identity_by_id(session.user_id).await {
        Ok(v) => v,
        Err(IdentityError::Missing) => return refresh_error(SessionError::Invalid),
        Err(_) => return unavailable(),
    };
    let settings = match settings(panel).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Err(e) = gates(&user, &settings) {
        return e;
    }
    let version = derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    if version != session.token_version {
        let _ = panel.auth_state.revoke_family(&session.family);
        return failure(
            StatusCode::UNAUTHORIZED,
            "TOKEN_REVOKED",
            "token has been revoked",
        );
    }
    if user.totp_enabled && enabled(&settings, "totp_enabled") && !session.totp_verified {
        let _ = panel.auth_state.revoke_family(&session.family);
        return failure(
            StatusCode::UNAUTHORIZED,
            "TOKEN_REVOKED",
            "two-factor authentication requires a new login",
        );
    }
    if enabled(&settings, "session_binding_enabled")
        && !session.binding.is_empty()
        && !bound.is_empty()
        && session.binding != bound
    {
        let _ = panel.auth_state.revoke_family(&session.family);
        return failure(
            StatusCode::UNAUTHORIZED,
            "SESSION_BINDING_MISMATCH",
            "Session network fingerprint changed, please login again",
        );
    }
    let bound = if enabled(&settings, "session_binding_enabled") {
        bound.as_str()
    } else {
        ""
    };
    match token_pair(
        panel,
        &user,
        version,
        bound,
        Some(&rotation),
        now,
        session.totp_verified,
    ) {
        Ok(pair) => success(pair),
        Err(e) => e,
    }
}
pub(super) async fn logout(State(state): State<Arc<AppState>>, request: Request) -> Response {
    use crate::panel::{bind_cookie, oauth_logout};
    let secure = bind_cookie::secure(&request);
    let pending = oauth_logout::read(request.headers());
    let mut response = logout_sessions(&state, request, pending).await;
    oauth_logout::clear(&mut response, secure);
    response
}

async fn logout_sessions(
    state: &AppState,
    request: Request,
    pending: crate::panel::oauth_logout::Logout,
) -> Response {
    let unsupported = || {
        failure(
            StatusCode::NOT_IMPLEMENTED,
            "OAUTH_LOGOUT_UNSUPPORTED",
            "OAuth logout is unsupported in this build",
        )
    };
    let Some(panel) = state.panel.as_ref() else {
        return if pending.unsupported || pending.has_state {
            unsupported()
        } else {
            unavailable()
        };
    };
    let req: RefreshRequest = body(request).await.unwrap_or_default();
    let failed = req
        .refresh_token
        .filter(|s| !s.is_empty())
        .is_some_and(|token| {
            matches!(
                panel.auth_state.revoke(&token),
                Err(SessionError::Unavailable)
            )
        });
    // As in Go, pending logout is best effort and reveals no lookup result.
    // Do not let a locked row prevent browser cleanup or refresh revocation.
    if let Some((session, browser)) = pending.pair
        && panel
            .store
            .consume_pending_logout(&session, &browser)
            .await
            .is_err()
    {
        eprintln!("pending OAuth logout could not be confirmed");
    }
    if failed {
        return unavailable();
    }
    if pending.unsupported {
        return unsupported();
    }
    success(json!({"message":"Logged out successfully"}))
}
#[derive(Deserialize)]
struct RegisterRequest {
    email: String,
    password: String,
    verify_code: Option<String>,
    invitation_code: Option<String>,
    promo_code: Option<String>,
    aff_code: Option<String>,
}

const REGISTRATION_SETTINGS: &[&str] = &[
    "backend_mode_enabled",
    "registration_enabled",
    "invitation_code_enabled",
    "email_verify_enabled",
    "turnstile_enabled",
    "tencent_captcha_enabled",
    "aliyun_captcha_enabled",
];

const REGISTRATION_ADDRESS_SETTINGS: &[&str] = &[
    "registration_email_blacklist",
    "registration_email_suffix_whitelist",
    "registration_email_domain_quota_enabled",
];

const SIGNUP_SETTINGS: &[&str] = &[
    "session_binding_enabled",
    "registration_email_blacklist",
    "registration_email_suffix_whitelist",
    "registration_email_domain_quota_enabled",
    "default_balance",
    "default_concurrency",
    "default_user_rpm_limit",
    "default_subscriptions",
    "default_platform_quotas",
    "auth_source_default_email_grant_on_signup",
    "auth_source_default_email_balance",
    "auth_source_default_email_concurrency",
    "auth_source_default_email_subscriptions",
    "auth_source_default_email_platform_quotas",
];

fn registration_captcha_error(settings: &SettingsValues) -> Option<Response> {
    let providers = [
        (
            "turnstile_enabled",
            "TURNSTILE_NOT_CONFIGURED",
            "turnstile not configured",
        ),
        (
            "tencent_captcha_enabled",
            "TENCENT_CAPTCHA_NOT_CONFIGURED",
            "tencent captcha not configured",
        ),
        (
            "aliyun_captcha_enabled",
            "ALIYUN_CAPTCHA_NOT_CONFIGURED",
            "aliyun captcha not configured",
        ),
    ];
    let mut enabled = providers
        .into_iter()
        .filter(|(key, _, _)| settings.get(key) == Some("true"));
    let (_, reason, message) = enabled.next()?;
    if enabled.next().is_some() {
        return Some(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "CAPTCHA_PROVIDER_CONFLICT",
            "multiple captcha providers are enabled",
        ));
    }
    Some(failure(StatusCode::SERVICE_UNAVAILABLE, reason, message))
}

pub(super) async fn register(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let Some(panel) = state.panel.as_ref() else {
        return registration_unsupported();
    };
    match register_password(panel, request).await {
        Ok(pair) => success(pair),
        Err(response) => response,
    }
}

fn registration_unsupported() -> Response {
    failure(
        StatusCode::NOT_IMPLEMENTED,
        "REGISTRATION_UNSUPPORTED",
        "registration is unsupported in this build",
    )
}

fn registration_settings(panel: &Panel) -> Result<SettingsRepository<'_>, Response> {
    panel
        .store
        .settings(SettingsLimits {
            value_bytes: 65536,
            query_rows: 32,
            output_bytes: 256 * 1024,
            ..SettingsLimits::default()
        })
        .map_err(|_| unavailable())
}

async fn registration_access(
    repository: &SettingsRepository<'_>,
) -> Result<SettingsValues, Response> {
    let settings = repository
        .get_many(REGISTRATION_SETTINGS)
        .await
        .map_err(|_| unavailable())?;
    if settings.get("backend_mode_enabled") == Some("true") {
        return Err((StatusCode::FORBIDDEN, Json(json!({"code":403,"message":"Backend mode is active. Registration and self-service auth flows are disabled."}))).into_response());
    }
    Ok(settings)
}

#[derive(Deserialize)]
struct CodeRequest {
    code: String,
}

pub(super) async fn validate_promo_code(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    let reason = match promo_preflight(panel, request).await {
        Ok(PromoStatus::Available { bonus: 0.0, .. }) => return success(json!({"valid":true})),
        Ok(PromoStatus::Available { bonus, .. }) => {
            return success(json!({"valid":true,"bonus_amount":bonus}));
        }
        Ok(PromoStatus::NotFound) => "PROMO_CODE_NOT_FOUND",
        Ok(PromoStatus::Expired) => "PROMO_CODE_EXPIRED",
        Ok(PromoStatus::Disabled) => "PROMO_CODE_DISABLED",
        Ok(PromoStatus::MaxUsed) => "PROMO_CODE_MAX_USED",
        Ok(PromoStatus::Invalid) => "PROMO_CODE_INVALID",
        Err(response) => return response,
    };
    success(json!({"valid":false,"error_code":reason}))
}

async fn promo_preflight(panel: &Panel, request: Request) -> Result<PromoStatus, Response> {
    let repository = registration_settings(panel)?;
    registration_access(&repository).await?;
    rate(
        &panel.auth_state,
        "validate-promo",
        &peer(&request),
        10,
        clock()?,
    )?;
    let settings = repository
        .get_many(&["promo_code_enabled"])
        .await
        .map_err(|_| unavailable())?;
    if settings.get("promo_code_enabled") == Some("false") {
        return Ok(PromoStatus::Disabled);
    }
    let CodeRequest { code } = body(request).await?;
    if code.is_empty() {
        return Err(bad_request("Invalid request: code is required"));
    }
    panel
        .store
        .promo_status(&code)
        .await
        .map_err(|_| unavailable())
}

pub(super) async fn validate_invitation_code(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    match invitation_preflight(panel, request).await {
        Ok(None) => success(json!({"valid":true})),
        Ok(Some(reason)) => success(json!({"valid":false,"error_code":reason})),
        Err(response) => response,
    }
}

async fn invitation_preflight(
    panel: &Panel,
    request: Request,
) -> Result<Option<&'static str>, Response> {
    let repository = registration_settings(panel)?;
    let settings = registration_access(&repository).await?;
    rate(
        &panel.auth_state,
        "validate-invitation",
        &peer(&request),
        10,
        clock()?,
    )?;
    if settings.get("invitation_code_enabled") != Some("true") {
        return Ok(Some("INVITATION_CODE_DISABLED"));
    }
    let CodeRequest { code } = body(request).await?;
    if code.is_empty() {
        return Err(bad_request("Invalid request: code is required"));
    }
    // Go's public endpoint tests the stored status, not expires_at. Actual
    // registration checks the deadline separately before verifying email.
    Ok(
        match panel
            .store
            .invitation_status(&code)
            .await
            .map_err(|_| unavailable())?
        {
            InvitationStatus::NotFound => Some("INVITATION_CODE_NOT_FOUND"),
            InvitationStatus::WrongType => Some("INVITATION_CODE_INVALID"),
            InvitationStatus::NotUnused => Some("INVITATION_CODE_USED"),
            InvitationStatus::PastDeadline | InvitationStatus::Available(_) => None,
        },
    )
}

// Both registration flows check the same invitation status. Callers choose
// when to verify the mailbox and whether to trim the submitted code.
async fn registration_invitation<'a>(
    panel: &Panel,
    settings: &SettingsValues,
    code: Option<&'a str>,
) -> Result<Option<Invitation<'a>>, Response> {
    if settings.get("invitation_code_enabled") != Some("true") {
        return Ok(None);
    }
    let code = code.filter(|code| !code.is_empty()).ok_or_else(|| {
        failure(
            StatusCode::BAD_REQUEST,
            "INVITATION_CODE_REQUIRED",
            "invitation code is required",
        )
    })?;
    let InvitationStatus::Available(invitation) = panel
        .store
        .invitation_status(code)
        .await
        .map_err(|_| unavailable())?
    else {
        return Err(invalid_invitation());
    };
    Ok(Some(invitation))
}

fn invalid_invitation() -> Response {
    failure(
        StatusCode::BAD_REQUEST,
        "INVITATION_CODE_INVALID",
        "invalid or used invitation code",
    )
}

#[derive(Deserialize)]
struct SendVerificationRequest {
    email: String,
}

async fn verification_recipient(request: Request) -> Result<String, Response> {
    let SendVerificationRequest { email } = body(request).await?;
    if !valid_email(&email) || !valid_address(&email) {
        return Err(bad_request("Invalid request: a valid email is required"));
    }
    Ok(email)
}

pub(super) async fn send_verification_code(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    match send_registration_code(panel, request).await {
        Ok(()) => verification_sent(),
        Err(response) => response,
    }
}

fn verification_sent() -> Response {
    success(json!({"message":"Verification code sent successfully","countdown":COOLDOWN}))
}

async fn send_registration_code(panel: &Panel, request: Request) -> Result<(), Response> {
    let repository = registration_settings(panel)?;
    let settings = registration_access(&repository).await?;
    rate(
        &panel.auth_state,
        "auth-send-verify-code",
        &peer(&request),
        5,
        clock()?,
    )?;
    let email = verification_recipient(request).await?;
    if let Some(response) = registration_captcha_error(&settings) {
        return Err(response);
    }
    check_registration_open(&settings, &email)?;
    let policy = repository
        .get_many(REGISTRATION_ADDRESS_SETTINGS)
        .await
        .map_err(|_| unavailable())?;
    check_registration_address(panel, &policy, &email).await?;
    send_mailbox_code(panel, &repository, &email).await
}

pub(super) async fn send_binding_code(
    panel: &Panel,
    user: &Identity,
    request: Request,
) -> Result<(), Response> {
    let email = verification_recipient(request).await?.to_ascii_lowercase();
    check_reserved_email(&email)?;
    let repository = registration_settings(panel)?;
    check_binding_policy(&repository, &email).await?;
    check_binding_ownership(panel, user, &email).await?;
    send_mailbox_code(panel, &repository, &email).await
}

// The binding policy never uses the domain-quota exception for signup.
async fn check_binding_policy(
    repository: &SettingsRepository<'_>,
    email: &str,
) -> Result<(), Response> {
    let settings = repository
        .get_many(&[
            "registration_email_blacklist",
            "registration_email_suffix_whitelist",
        ])
        .await
        .map_err(|_| unavailable())?;
    if let Some(allowed) = unmet_suffix_allowlist(&settings, email)? {
        return Err(suffix_not_allowed(&allowed));
    }
    Ok(())
}

async fn check_binding_ownership(
    panel: &Panel,
    user: &Identity,
    email: &str,
) -> Result<(), Response> {
    if panel
        .store
        .binding_email_conflicts(user, email)
        .await
        .map_err(registration_error)?
    {
        return Err(registration_error(RegistrationError::ExistingEmail));
    }
    Ok(())
}

async fn send_mailbox_code(
    panel: &Panel,
    repository: &SettingsRepository<'_>,
    email: &str,
) -> Result<(), Response> {
    let smtp_settings = repository
        .get_many(SMTP_KEYS)
        .await
        .map_err(|_| unavailable())?;
    let smtp = Smtp::from_settings(&smtp_settings).map_err(email_error)?;
    panel
        .email_verification
        .send_mailbox(smtp, email, clock()?)
        .await
        .map_err(email_error)
}

fn check_registration_open(settings: &SettingsValues, email: &str) -> Result<(), Response> {
    if settings.get("registration_enabled") != Some("true") {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "REGISTRATION_DISABLED",
            "registration is currently disabled",
        ));
    }
    check_reserved_email(email)
}

fn check_reserved_email(email: &str) -> Result<(), Response> {
    let email = email.to_ascii_lowercase();
    if [
        "@linuxdo-connect.invalid",
        "@oidc-connect.invalid",
        "@wechat-connect.invalid",
        "@dingtalk-connect.invalid",
    ]
    .iter()
    .any(|suffix| email.ends_with(suffix))
    {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "EMAIL_RESERVED",
            "email is reserved",
        ));
    }
    Ok(())
}

fn registration_error(error: RegistrationError) -> Response {
    match error {
        RegistrationError::DomainLimit => failure(
            StatusCode::BAD_REQUEST,
            "EMAIL_DOMAIN_REGISTRATION_LIMIT",
            "this email domain cannot register another account; use a mainstream email or contact support to add the enterprise domain",
        ),
        RegistrationError::InvalidInvitation => invalid_invitation(),
        RegistrationError::ExistingEmail => {
            failure(StatusCode::CONFLICT, "EMAIL_EXISTS", "email already exists")
        }
        _ => unavailable(),
    }
}

async fn check_registration_address(
    panel: &Panel,
    settings: &SettingsValues,
    email: &str,
) -> Result<Option<DomainQuota>, Response> {
    // Preserve duplicate-inbox precedence over the domain limit. Creation
    // repeats both checks under the original Go transaction locks.
    if panel
        .store
        .registration_email_exists(email)
        .await
        .map_err(registration_error)?
    {
        return Err(registration_error(RegistrationError::ExistingEmail));
    }
    check_registration_quota(panel, settings, email).await
}

// Pending OAuth send-code skips the alias gate. Creation handles conflicts
// separately so only an exact address can trigger an account choice.
async fn check_registration_quota(
    panel: &Panel,
    settings: &SettingsValues,
    email: &str,
) -> Result<Option<DomainQuota>, Response> {
    let Some(whitelist) = unmet_suffix_allowlist(settings, email)? else {
        return Ok(None);
    };
    if settings.get("registration_email_domain_quota_enabled") == Some("true") {
        return panel
            .store
            .check_registration_domain(email)
            .await
            .map(Some)
            .map_err(registration_error);
    }
    Err(suffix_not_allowed(&whitelist))
}

// Return the configured allowlist only for an address outside it. The caller
// determines whether a signup quota can make an exception.
fn unmet_suffix_allowlist(
    settings: &SettingsValues,
    email: &str,
) -> Result<Option<Vec<String>>, Response> {
    use sub2api_store::registration::AddressError;
    sub2api_store::registration::unmet_suffix_allowlist(settings, email).map_err(
        |error| match error {
            AddressError::Blocked => failure(
                StatusCode::BAD_REQUEST,
                "EMAIL_BLOCKED",
                "this email address is not allowed",
            ),
            AddressError::Malformed => unavailable(),
        },
    )
}

fn suffix_not_allowed(whitelist: &[String]) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({
        "code":400,"reason":"EMAIL_SUFFIX_NOT_ALLOWED",
        "message":format!("email suffix is not allowed, allowed suffixes: {}", whitelist.join(", ")),
        "metadata":{"allowed_suffixes":whitelist.join(","),"allowed_suffix_count":whitelist.len().to_string()}
    }))).into_response()
}

async fn register_password(panel: &Panel, request: Request) -> Result<Value, Response> {
    let repository = registration_settings(panel)?;
    let settings = registration_access(&repository).await?;
    let peer = peer(&request);
    let bound = binding(&peer, request.headers());
    rate(&panel.auth_state, "auth-register", &peer, 5, clock()?)?;
    let input: RegisterRequest = body(request).await?;
    if input.email.chars().take(256).count() > 255
        || !valid_email(&input.email)
        || input.password.chars().take(6).count() < 6
    {
        return Err(bad_request(
            "Invalid request: a valid email and a password of at least six characters are required",
        ));
    }
    let needs_email = settings.get("email_verify_enabled") == Some("true");
    let has_code = input
        .verify_code
        .as_deref()
        .is_some_and(|code| !code.trim().is_empty());
    if !(needs_email && has_code)
        && let Some(response) = registration_captcha_error(&settings)
    {
        return Err(response);
    }
    check_registration_open(&settings, &input.email)?;
    let invitation =
        registration_invitation(panel, &settings, input.invitation_code.as_deref()).await?;
    if needs_email {
        let code = input
            .verify_code
            .as_deref()
            .filter(|code| !code.is_empty())
            .ok_or_else(|| {
                failure(
                    StatusCode::BAD_REQUEST,
                    "EMAIL_VERIFY_REQUIRED",
                    "email verification is required",
                )
            })?;
        panel
            .email_verification
            .verify_mailbox(&input.email, code, clock()?)
            .map_err(email_error)?;
    }
    let signup = repository
        .get_many(SIGNUP_SETTINGS)
        .await
        .map_err(|_| unavailable())?;
    let domain_quota = check_registration_address(panel, &signup, &input.email).await?;
    let defaults = signup_defaults(&signup);
    let hash = panel
        .passwords
        .hash(input.password.as_bytes())
        .await
        .map_err(|error| match error {
            sub2api_auth::password::PasswordError::InputTooLong => {
                bad_request("Invalid request: password exceeds 72 bytes")
            }
            _ => unavailable(),
        })?;
    let expected: Vec<_> = REGISTRATION_SETTINGS
        .iter()
        .map(|key| (*key, settings.get(key)))
        .chain(SIGNUP_SETTINGS.iter().map(|key| (*key, signup.get(key))))
        .collect();
    let balance = format!("{:.8}", defaults.balance);
    let user = panel
        .store
        .create_password_account(PasswordRegistration {
            invitation,
            promo_code: input.promo_code.as_deref(),
            affiliate_code: input.aff_code.as_deref(),
            domain_quota,
            email: &input.email,
            password_hash: hash.expose_hash(),
            balance: &balance,
            concurrency: defaults.concurrency,
            rpm_limit: defaults.rpm_limit,
            settings: &expected,
        })
        .await
        .map_err(registration_error)?;
    let version = derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    let bound = if signup.get("session_binding_enabled") == Some("true") {
        &bound
    } else {
        ""
    };
    let user_json = user_dto(&user)?;
    let mut pair = token_pair(panel, &user, version, bound, None, clock()?, false)?;
    pair["user"] = user_json;
    Ok(pair)
}

struct SignupDefaults {
    balance: f64,
    concurrency: i32,
    rpm_limit: i32,
}

fn signup_defaults(settings: &SettingsValues) -> SignupDefaults {
    let provider_grant = settings.get("auth_source_default_email_grant_on_signup") == Some("true");
    let number = |key| {
        settings
            .get(key)
            .and_then(|raw| raw.parse::<f64>().ok())
            .filter(|value| value.is_finite() && *value >= 0.0)
    };
    let positive_int = |key| {
        settings
            .get(key)
            .and_then(|raw| raw.parse::<i32>().ok())
            .filter(|value| *value > 0)
    };
    let mut balance = number("default_balance").unwrap_or(0.0);
    let mut concurrency = positive_int("default_concurrency").unwrap_or(5);
    if provider_grant {
        balance = settings
            .get("auth_source_default_email_balance")
            .and_then(|raw| raw.trim().parse::<f64>().ok())
            .filter(|value| value.is_finite())
            .map_or(0.0, |value| if value >= 0.0 { value } else { balance });
        concurrency = settings
            .get("auth_source_default_email_concurrency")
            .and_then(|raw| raw.trim().parse::<i32>().ok())
            .map_or(5, |value| if value > 0 { value } else { concurrency });
    }
    let rpm_limit = settings
        .get("default_user_rpm_limit")
        .and_then(|raw| raw.parse::<i32>().ok())
        .filter(|value| *value >= 0)
        .unwrap_or(0);
    SignupDefaults {
        balance,
        concurrency,
        rpm_limit,
    }
}
