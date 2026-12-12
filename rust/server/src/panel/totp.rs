use super::{Authenticated, Scope, authenticate, peer_ip, user_agent};
use crate::{
    AppState, auth_http,
    email_verification::{EmailError, SMTP_KEYS, Smtp},
    totp_login::{ChallengeError, SETUP_TTL, STEP_UP_TTL, StepUpKey},
};
use axum::{
    Json,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use sub2api_auth::{derived_token_version, password::PasswordError};
use sub2api_store::profile::ProfileError;

#[derive(Serialize)]
struct Status {
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled_at: Option<i64>,
    feature_enabled: bool,
}

pub(crate) async fn read_totp_status(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let headers = request.headers();
    let auth = match authenticate(
        &state,
        headers,
        &peer_ip(&request),
        &user_agent(headers),
        Scope::Global,
    )
    .await
    {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let data = Status {
        enabled: auth.user.totp_enabled,
        enabled_at: auth
            .user
            .totp_enabled_at
            .map(|at| chrono::DateTime::<chrono::Utc>::from(at).timestamp()),
        feature_enabled: auth
            .settings
            .get("totp_enabled")
            .is_some_and(|value| value == "true"),
    };
    Json(json!({"code":0,"message":"success","data":data})).into_response()
}

pub(crate) async fn read_totp_verification_method(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let headers = request.headers();
    let auth = match authenticate(
        &state,
        headers,
        &peer_ip(&request),
        &user_agent(headers),
        Scope::Global,
    )
    .await
    {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let method = if uses_email(&auth) {
        "email"
    } else {
        "password"
    };
    Json(json!({"code":0,"message":"success","data":{"method":method}})).into_response()
}

fn uses_email(auth: &Authenticated) -> bool {
    auth.user.role != "admin" && email_enabled(auth)
}

fn email_enabled(auth: &Authenticated) -> bool {
    auth.settings
        .get("email_verify_enabled")
        .is_some_and(|value| value == "true")
}

fn feature_on(auth: &Authenticated) -> bool {
    auth.settings
        .get("totp_enabled")
        .is_some_and(|value| value == "true")
}

fn unavailable() -> Response {
    auth_http::failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "TOTP_UNAVAILABLE",
        "TOTP operation unavailable",
    )
}

fn not_enabled() -> Response {
    auth_http::failure(
        StatusCode::BAD_REQUEST,
        "TOTP_NOT_ENABLED",
        "totp feature is not enabled",
    )
}

fn already_enabled() -> Response {
    auth_http::failure(
        StatusCode::BAD_REQUEST,
        "TOTP_ALREADY_ENABLED",
        "totp is already enabled for this account",
    )
}

fn expired_setup() -> Response {
    auth_http::failure(
        StatusCode::BAD_REQUEST,
        "TOTP_SETUP_EXPIRED",
        "totp setup session expired",
    )
}

fn version(auth: &Authenticated) -> i64 {
    derived_token_version(&auth.user.email, auth.user.password_hash.expose_secret(), 0)
}

pub(super) fn authenticate_totp_request<'a>(
    state: &'a AppState,
    request: &Request,
) -> impl Future<Output = Result<Authenticated, Response>> + Send + use<'a> {
    let headers = request.headers().clone();
    let peer = peer_ip(request);
    let agent = user_agent(&headers);
    async move { authenticate(state, &headers, &peer, &agent, Scope::Global).await }
}

#[derive(Deserialize)]
struct VerificationRequest {
    password: Option<String>,
    email_code: Option<String>,
}

async fn verify_identity(
    panel: &super::Panel,
    auth: &Authenticated,
    input: VerificationRequest,
) -> Result<(), Response> {
    if uses_email(auth) {
        let Some(code) = input.email_code.as_deref().filter(|code| !code.is_empty()) else {
            return Err(auth_http::failure(
                StatusCode::BAD_REQUEST,
                "VERIFY_CODE_REQUIRED",
                "email verification code is required",
            ));
        };
        let now = auth_http::clock()?;
        return panel
            .email_verification
            .verify(auth.user.id, version(auth), code, now)
            .map_err(email_error);
    }
    let Some(password) = input.password.filter(|password| !password.is_empty()) else {
        return Err(auth_http::failure(
            StatusCode::BAD_REQUEST,
            "PASSWORD_REQUIRED",
            "password is required",
        ));
    };
    match panel
        .passwords
        .verify(password.as_bytes(), auth.user.password_hash.expose_secret())
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) | Err(PasswordError::MalformedHash | PasswordError::InputTooLong) => {
            Err(auth_http::failure(
                StatusCode::BAD_REQUEST,
                "PASSWORD_INCORRECT",
                "current password is incorrect",
            ))
        }
        Err(_) => Err(unavailable()),
    }
}

fn email_error(error: EmailError) -> Response {
    let (status, reason, message) = match error {
        EmailError::Unconfigured => (
            StatusCode::SERVICE_UNAVAILABLE,
            "EMAIL_NOT_CONFIGURED",
            "email service not configured",
        ),
        EmailError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "EMAIL_SEND_UNAVAILABLE",
            "email verification service temporarily unavailable",
        ),
        EmailError::Cooldown => (
            StatusCode::TOO_MANY_REQUESTS,
            "VERIFY_CODE_TOO_FREQUENT",
            "please wait before requesting a new code",
        ),
        EmailError::InvalidCode => (
            StatusCode::BAD_REQUEST,
            "INVALID_VERIFY_CODE",
            "invalid or expired verification code",
        ),
        EmailError::TooManyAttempts => (
            StatusCode::TOO_MANY_REQUESTS,
            "VERIFY_CODE_MAX_ATTEMPTS",
            "too many failed attempts, please request a new code",
        ),
    };
    auth_http::failure(status, reason, message)
}

pub(crate) async fn send_totp_code(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_totp_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if !email_enabled(&auth) {
        return auth_http::failure(
            StatusCode::BAD_REQUEST,
            "EMAIL_VERIFY_NOT_ENABLED",
            "email verification is not enabled",
        );
    }
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let Ok(repository) = panel.store.settings(Default::default()) else {
        return email_error(EmailError::Unavailable);
    };
    let Ok(settings) = repository.get_many(SMTP_KEYS).await else {
        return email_error(EmailError::Unavailable);
    };
    let smtp = match Smtp::from_settings(&settings) {
        Ok(smtp) => smtp,
        Err(err) => return email_error(err),
    };
    let now = match auth_http::clock() {
        Ok(now) => now,
        Err(response) => return response,
    };
    match panel
        .email_verification
        .send(auth.user.id, version(&auth), smtp, &auth.user.email, now)
        .await
    {
        Ok(()) => totp_success(),
        Err(err) => email_error(err),
    }
}

pub(crate) async fn start_totp_setup(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_totp_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if !feature_on(&auth) {
        return not_enabled();
    }
    if auth.user.totp_enabled {
        return already_enabled();
    }
    let input = match auth_http::body(request).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    if let Err(response) = verify_identity(panel, &auth, input).await {
        return response;
    }
    let Some(totp) = &panel.totp_login else {
        return unavailable();
    };
    let now = match auth_http::clock() {
        Ok(now) => now,
        Err(response) => return response,
    };
    let Ok((secret, token)) = totp.issue_setup(auth.user.id, version(&auth), now) else {
        return unavailable();
    };
    let mut url = reqwest::Url::parse("otpauth://totp/Sub2API:").expect("fixed TOTP URL");
    url.path_segments_mut()
        .expect("TOTP URL can hold path segments")
        .clear()
        .push(&format!("Sub2API:{}", auth.user.email));
    url.query_pairs_mut()
        .append_pair("algorithm", "SHA1")
        .append_pair("digits", "6")
        .append_pair("issuer", "Sub2API")
        .append_pair("period", "30")
        .append_pair("secret", &secret);
    let mut response = Json(json!({"code":0,"message":"success","data":{"secret":&**secret,"qr_code_url":url.as_str(),"setup_token":token,"countdown":SETUP_TTL}})).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

#[derive(Deserialize)]
struct EnableRequest {
    setup_token: String,
    totp_code: String,
}

pub(crate) async fn enable_totp(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_totp_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if !feature_on(&auth) {
        return not_enabled();
    }
    if auth.user.totp_enabled {
        return already_enabled();
    }
    let input: EnableRequest = match auth_http::body(request).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    if input.setup_token.is_empty() || input.totp_code.chars().count() != 6 {
        return super::handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: setup_token and a six-character totp_code are required",
        );
    }
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let Some(totp) = &panel.totp_login else {
        return unavailable();
    };
    let now = match auth_http::clock() {
        Ok(now) => now,
        Err(response) => return response,
    };
    let encrypted = match totp.finish_setup(
        auth.user.id,
        version(&auth),
        &input.setup_token,
        &input.totp_code,
        now,
    ) {
        Ok(encrypted) => encrypted,
        Err(ChallengeError::Invalid) => return expired_setup(),
        Err(ChallengeError::WrongCode) => {
            return auth_http::failure(
                StatusCode::BAD_REQUEST,
                "TOTP_INVALID_CODE",
                "invalid totp code",
            );
        }
        Err(ChallengeError::TooManyAttempts) => {
            return auth_http::failure(
                StatusCode::TOO_MANY_REQUESTS,
                "TOTP_TOO_MANY_ATTEMPTS",
                "too many verification attempts, please try again later",
            );
        }
        Err(ChallengeError::Unavailable) => return unavailable(),
    };
    match panel.store.enable_totp(&auth.user, &encrypted).await {
        Ok(()) => totp_success(),
        Err(ProfileError::CredentialsChanged) => expired_setup(),
        Err(_) => unavailable(),
    }
}

pub(crate) async fn disable_totp(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_totp_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let input = match auth_http::body(request).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    if !auth.user.totp_enabled {
        return auth_http::failure(
            StatusCode::BAD_REQUEST,
            "TOTP_NOT_SETUP",
            "totp is not set up for this account",
        );
    }
    let panel = state.panel.as_ref().expect("authentication requires panel");
    if let Err(response) = verify_identity(panel, &auth, input).await {
        return response;
    }
    match panel.store.disable_totp(&auth.user).await {
        Ok(()) => totp_success(),
        Err(ProfileError::CredentialsChanged) => auth_http::failure(
            StatusCode::CONFLICT,
            "TOTP_ENROLLMENT_CHANGED",
            "totp enrollment or account credentials changed",
        ),
        Err(_) => unavailable(),
    }
}

fn totp_success() -> Response {
    Json(json!({"code":0,"message":"success","data":{"success":true}})).into_response()
}

#[derive(Deserialize)]
struct StepUpRequest {
    code: String,
}

fn step_up_key(auth: &Authenticated) -> Option<(StepUpKey, &str)> {
    let encrypted = auth
        .user
        .totp_secret_encrypted
        .as_ref()
        .filter(|_| auth.user.totp_enabled)?
        .expose_secret();
    Some((
        StepUpKey::new(auth.user.id, version(auth), &auth.session_id, encrypted),
        encrypted,
    ))
}

pub(crate) async fn step_up(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_totp_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let input = match auth_http::body::<StepUpRequest>(request).await {
        Ok(input) if !input.code.is_empty() => input,
        _ => return super::handler_error(StatusCode::BAD_REQUEST, 400, "TOTP code is required"),
    };
    let Some((key, encrypted)) = step_up_key(&auth) else {
        return auth_http::failure(
            StatusCode::BAD_REQUEST,
            "TOTP_NOT_SETUP",
            "totp is not set up for this account",
        );
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let Some(totp) = &panel.totp_login else {
        return unavailable();
    };
    let now = match auth_http::clock() {
        Ok(now) => now,
        Err(response) => return response,
    };
    let valid = match totp.verify(encrypted, &input.code, now) {
        Ok(valid) => valid,
        Err(_) => {
            return auth_http::failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "TOTP_VERIFY_ERROR",
                "failed to verify totp code",
            );
        }
    };
    match totp.grant_step_up(key, now, valid) {
        Ok(()) => Json(
            json!({"code":0,"message":"success","data":{"verified":true,"expires_in":STEP_UP_TTL}}),
        )
        .into_response(),
        Err(error) => auth_http::challenge_error(error),
    }
}

pub(super) fn require_step_up(panel: &super::Panel, auth: &Authenticated) -> Result<(), Response> {
    let Some((key, _)) = step_up_key(auth) else {
        return Err(super::error(
            StatusCode::FORBIDDEN,
            "STEP_UP_TOTP_NOT_ENABLED",
            "This operation requires two-factor authentication; please enable TOTP first",
        ));
    };
    let unavailable = || {
        super::error(
            StatusCode::SERVICE_UNAVAILABLE,
            "STEP_UP_UNAVAILABLE",
            "Step-up verification service unavailable",
        )
    };
    let totp = panel.totp_login.as_ref().ok_or_else(unavailable)?;
    let now = auth_http::clock().map_err(|_| unavailable())?;
    if !totp.has_step_up(key, now).map_err(|_| unavailable())? {
        return Err(super::error(
            StatusCode::FORBIDDEN,
            "STEP_UP_REQUIRED",
            "This operation requires recent two-factor verification",
        ));
    }
    Ok(())
}
