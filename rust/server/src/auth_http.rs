//! Real database/password login with explicitly process-local refresh sessions.
//! This transport is experimental: auth state is process-local.
use crate::{
    AppState,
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
    settings::SettingsLimits,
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
fn success(data: Value) -> Response {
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
    let agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .chars()
        .take(512)
        .collect::<String>();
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
pub(super) async fn body<T: for<'de> Deserialize<'de>>(request: Request) -> Result<T, Response> {
    let bytes = tokio::time::timeout(
        Duration::from_secs(2),
        to_bytes(request.into_body(), BODY_LIMIT),
    )
    .await
    .map_err(|_| bad_request("Invalid request: body timed out"))?
    .map_err(|_| {
        failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "REQUEST_TOO_LARGE",
            "request body exceeds limit",
        )
    })?;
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
    family: Option<&str>,
    now: u64,
    totp_verified: bool,
) -> Result<Value, Response> {
    let (refresh, session) = panel
        .auth_state
        .issue(user.id, version, bound, family, now, totp_verified)
        .map_err(|_| unavailable())?;
    let access = i64::try_from(now)
        .map_err(|_| unavailable())
        .and_then(|now| {
            access_claims(
                user.id,
                &user.email,
                &user.role,
                version,
                &session.family,
                &session.binding,
                now,
                ACCESS_SECONDS,
            )
            .map_err(|_| unavailable())
        })
        .and_then(|claims| sign_hs256(&claims, &panel.secret).map_err(|_| unavailable()));
    match access {
        Ok(access) => Ok(
            json!({"access_token":access,"refresh_token":refresh,"expires_in":ACCESS_SECONDS,"token_type":"Bearer"}),
        ),
        Err(error) => {
            let _ = panel.auth_state.revoke(&refresh);
            Err(error)
        }
    }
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
    let session = match panel.auth_state.consume(&token, now) {
        Ok(v) => v,
        Err(e) => return refresh_error(e),
    };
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
        Some(&session.family),
        now,
        session.totp_verified,
    ) {
        Ok(pair) => success(pair),
        Err(e) => e,
    }
}
pub(super) async fn logout(State(state): State<Arc<AppState>>, request: Request) -> Response {
    // OAuth pending-session consumption/cookie cleanup is not implemented. Do not
    // silently claim those sessions were revoked when a browser presents them.
    if request.headers().contains_key("cookie") {
        return failure(
            StatusCode::NOT_IMPLEMENTED,
            "OAUTH_LOGOUT_UNSUPPORTED",
            "OAuth logout is unsupported in this build",
        );
    }
    let req: RefreshRequest = body(request).await.unwrap_or_default();
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    if let Some(token) = req.refresh_token.filter(|s| !s.is_empty())
        && matches!(
            panel.auth_state.revoke(&token),
            Err(SessionError::Unavailable)
        )
    {
        return unavailable();
    }
    success(json!({"message":"Logged out successfully"}))
}
#[derive(Deserialize)]
struct RegisterRequest {
    email: String,
    password: String,
    verify_code: Option<String>,
    invitation_code: Option<String>,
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

fn registration_captcha_error(
    settings: &sub2api_store::settings::SettingsValues,
) -> Option<Response> {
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
    if let Some(panel) = state.panel.as_ref()
        && let Err(response) = check_registration_request(panel, request).await
    {
        return response;
    }
    registration_unsupported()
}

fn registration_unsupported() -> Response {
    failure(
        StatusCode::NOT_IMPLEMENTED,
        "REGISTRATION_UNSUPPORTED",
        "registration is unsupported in this build",
    )
}

async fn check_registration_request(panel: &Panel, request: Request) -> Result<(), Response> {
    let repository = panel
        .store
        .settings(SettingsLimits::default())
        .map_err(|_| unavailable())?;
    let settings = repository
        .get_many(REGISTRATION_SETTINGS)
        .await
        .map_err(|_| unavailable())?;
    if settings.get("backend_mode_enabled") == Some("true") {
        return Err((StatusCode::FORBIDDEN, Json(json!({"code":403,"message":"Backend mode is active. Registration and self-service auth flows are disabled."}))).into_response());
    }
    rate(
        &panel.auth_state,
        "auth-register",
        &peer(&request),
        5,
        clock()?,
    )?;
    let input: RegisterRequest = body(request).await?;
    if !valid_email(&input.email) || input.password.chars().take(6).count() < 6 {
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
    if settings.get("registration_enabled") != Some("true") {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "REGISTRATION_DISABLED",
            "registration is currently disabled",
        ));
    }
    let email = input.email.to_ascii_lowercase();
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
    if settings.get("invitation_code_enabled") == Some("true") {
        return Err(match input.invitation_code.as_deref() {
            None | Some("") => failure(
                StatusCode::BAD_REQUEST,
                "INVITATION_CODE_REQUIRED",
                "invitation code is required",
            ),
            Some(_) => registration_unsupported(),
        });
    }
    if needs_email && input.verify_code.as_deref().is_none_or(str::is_empty) {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "EMAIL_VERIFY_REQUIRED",
            "email verification is required",
        ));
    }
    Ok(())
}
