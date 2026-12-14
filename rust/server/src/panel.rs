//! Staged Vue-panel transport backed by the real user/profile repositories.
//! Authorization failures use the original middleware's string envelopes, while
//! handler successes/errors use the original numeric envelopes. A missing or
//! unsupported dependency is always an explicit failure, never a synthetic user.
use crate::{
    AppState,
    config::PanelConfig,
    panel_rate_limit::{PanelRateLimiter, Scope},
};
use axum::{
    Json,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use sub2api_auth::{
    JwtError, JwtSecret, derived_token_version, session_binding_hash, validate_jwt,
};
use sub2api_store::{
    LocalStore,
    identity::{Identity, IdentityError},
    profile::{ProfileError, ProfileExtras, ProfilePatch, SessionAudit, SessionEvent},
    settings::SettingsError,
};

mod admin_key;
pub(super) mod bind_cookie;
mod identity_start;
pub(super) mod linuxdo_exchange;
pub(super) mod linuxdo_start;
pub(super) mod oauth_logout;
pub(super) use identity_start::start_identity_binding;
pub(super) mod self_affiliate;
pub(super) mod self_announcements;
pub(super) mod self_channels;
pub(super) mod self_external;
pub(super) mod self_mcp;
pub(super) mod self_monitors;
pub(super) mod self_notice;
pub(super) mod self_passkeys;
pub(super) mod self_recovery;
pub(super) mod self_redeem;
pub(super) mod self_subscriptions;
mod totp;
pub(super) use admin_key::revoke_legacy_admin_key;
pub(super) use totp::{
    disable_totp, enable_totp, read_totp_status, read_totp_verification_method, send_totp_code,
    start_totp_setup, step_up,
};

pub(super) struct Panel {
    pub(super) store: LocalStore,
    pub(super) secret: JwtSecret,
    pub(super) run_mode: String,
    pub(super) passwords: sub2api_auth::password::PasswordWorker,
    pub(super) auth_state: crate::refresh::AuthState,
    pub(super) email_verification: crate::email_verification::EmailVerification,
    pub(super) totp_login: Option<crate::totp_login::TotpLogin>,
    pub(super) ceremonies: crate::auth_http::ceremony::Ceremonies,
    rate_limiter: PanelRateLimiter,
    profile_writes: Arc<tokio::sync::Semaphore>,
}

impl Panel {
    pub(super) fn check_public_ip(
        &self,
        ip: std::net::IpAddr,
        settings: Option<&str>,
    ) -> Result<(), Response> {
        self.rate_limiter
            .check_public(ip, settings)
            .map_err(|wait| {
                let seconds = (wait.as_secs() + u64::from(wait.subsec_nanos() != 0)).max(1);
                let mut response = error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "Too many requests, please slow down and try again later",
                );
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, seconds.into());
                response
            })
    }

    pub(super) fn open(
        config: &PanelConfig,
        timezone: &str,
    ) -> Result<Self, crate::config::ConfigError> {
        Ok(Self {
            store: config
                .open_store()?
                .with_server_timezone(timezone)
                .map_err(|_| crate::config::ConfigError("invalid server timezone text"))?,
            secret: JwtSecret::new(config.jwt_secret.as_bytes()),
            run_mode: config.run_mode.clone(),
            passwords: sub2api_auth::password::PasswordWorker::new(Default::default())
                .expect("default password limits are valid"),
            auth_state: crate::refresh::AuthState::default(),
            email_verification: crate::email_verification::EmailVerification::default(),
            ceremonies: Default::default(),
            totp_login: config
                .totp_key()?
                .map(|key| crate::totp_login::TotpLogin::new(&key))
                .transpose()
                .map_err(|_| crate::config::ConfigError("invalid TOTP encryption key"))?,
            rate_limiter: PanelRateLimiter::default(),
            profile_writes: Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }
}

pub(super) fn error(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({"code":code,"message":message})),
    )
        .into_response()
}

fn handler_error(status: StatusCode, code: i64, message: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({"code":code,"message":message})),
    )
        .into_response()
}

fn bearer(headers: &HeaderMap) -> Result<&str, Response> {
    let missing = || {
        error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "Authorization header is required",
        )
    };
    let invalid = || {
        error(
            StatusCode::UNAUTHORIZED,
            "INVALID_AUTH_HEADER",
            "Authorization header format must be 'Bearer {token}'",
        )
    };
    let header = headers.get("authorization").ok_or_else(missing)?;
    if header.as_bytes().is_empty() {
        return Err(missing());
    }
    let value = std::str::from_utf8(header.as_bytes()).map_err(|_| invalid())?;
    let (scheme, token) = value.split_once(' ').ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(invalid());
    }
    // Go's strings.TrimSpace: Unicode White_Space only.
    let token = token.trim_matches(char::is_whitespace);
    if token.is_empty() {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "EMPTY_TOKEN",
            "Token cannot be empty",
        ));
    }
    Ok(token)
}

// Keep the Go order: remove invalid sequences, trim, then cap at a valid
// UTF-8 boundary. Save at most 512 bytes even for a very long input header.
pub(super) fn user_agent(headers: &HeaderMap) -> String {
    const LIMIT: usize = 512;
    let Some(raw) = headers.get("user-agent") else {
        return String::new();
    };
    let mut chars = raw
        .as_bytes()
        .utf8_chunks()
        .flat_map(|chunk| chunk.valid().chars())
        .skip_while(|ch| ch.is_whitespace());
    let mut value = String::with_capacity(raw.len().min(LIMIT));
    while let Some(ch) = chars.next() {
        if value.len() + ch.len_utf8() > LIMIT {
            // A space in the prefix is internal if non-space text follows it.
            if !ch.is_whitespace() || chars.any(|c| !c.is_whitespace()) {
                return value;
            }
            break;
        }
        value.push(ch);
    }
    value.truncate(value.trim_end().len());
    value
}

// Only borrow Sync request metadata across awaits, never the request body.
struct AuthRequest<'a> {
    headers: &'a HeaderMap,
    method: &'a axum::http::Method,
    path: &'a str,
    peer: String,
}
impl<'a> From<&'a Request> for AuthRequest<'a> {
    fn from(request: &'a Request) -> Self {
        Self {
            headers: request.headers(),
            method: request.method(),
            path: request
                .extensions()
                .get::<axum::extract::MatchedPath>()
                .map_or("", |path| path.as_str()),
            peer: request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip().to_string())
                .unwrap_or_default(),
        }
    }
}
impl AuthRequest<'_> {
    fn audit_path(&self) -> String {
        // Axum uses a distinct static route for DELETE .../email; Go uses
        // the same wildcard as for all other account binding deletions.
        if self.method == axum::http::Method::DELETE
            && self.path == "/api/v1/user/account-bindings/email"
        {
            return "/api/v1/user/account-bindings/:provider".into();
        }
        self.path
            .replace("{id}", ":id")
            .replace("{provider}", ":provider")
    }
}

struct Authenticated {
    user: Identity,
    settings: BTreeMap<String, String>,
    session_id: String,
}

async fn authenticate(
    state: &AppState,
    request: AuthRequest<'_>,
    rate_scope: Scope,
) -> Result<Authenticated, Response> {
    let token = bearer(request.headers)?;
    let Some(panel) = state.panel.as_ref() else {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        ));
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(i64::MAX);
    let claims = match validate_jwt(token, &panel.secret, now) {
        Ok(claims) => claims,
        Err(JwtError::Expired { .. }) => {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "TOKEN_EXPIRED",
                "Token has expired",
            ));
        }
        Err(JwtError::InvalidToken | JwtError::TokenTooLarge) => {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "INVALID_TOKEN",
                "Invalid token",
            ));
        }
    };
    let user = match panel.store.identity_by_id(claims.user_id).await {
        Ok(user) => user,
        Err(IdentityError::Missing) => {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "USER_NOT_FOUND",
                "User not found",
            ));
        }
        Err(_) => {
            return Err(error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "Failed to load user",
            ));
        }
    };
    if user.status != "active" {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "USER_INACTIVE",
            "User account is not active",
        ));
    }
    let version = derived_token_version(&user.email, user.password_hash.expose_secret(), 0);
    if version != claims.token_version {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "TOKEN_REVOKED",
            "Token has been revoked (password changed)",
        ));
    }
    let mut keys: Vec<&str> = vec![
        "session_binding_enabled",
        "backend_mode_enabled",
        "panel_rate_limit_settings",
        "totp_enabled",
        "email_verify_enabled",
    ];
    keys.extend_from_slice(sub2api_server_profile_keys());
    let repository = panel
        .store
        .settings(sub2api_store::settings::SettingsLimits::default())
        .map_err(|_| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "Failed to load settings",
            )
        })?;
    let values = match repository.get_many(&keys).await {
        Ok(values) => values,
        // The original binding switch fails open to false on a settings read
        // error, but profile binding flags would be fabricated. Refuse instead.
        Err(_) => {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                "Panel settings are unavailable",
            ));
        }
    };
    let settings: BTreeMap<String, String> = values
        .iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    if settings
        .get("session_binding_enabled")
        .is_some_and(|raw| raw == "true")
    {
        let agent = user_agent(request.headers);
        let current = session_binding_hash(&request.peer, &agent);
        if !claims.bnd.is_empty() && !current.is_empty() && current != claims.bnd {
            // Revoke before awaiting audit I/O. An absent family (legacy JWT)
            // must never turn a mismatch into a user-wide sign-out.
            if !claims.sid.is_empty() && panel.auth_state.revoke_family(&claims.sid).is_err() {
                eprintln!("failed to revoke mismatched session family");
            }
            let path = request.audit_path();
            let event = SessionAudit {
                user_id: user.id,
                email: &claims.email,
                role: &claims.role,
                event: SessionEvent::Mismatch {
                    method: request.method.as_str(),
                    path: &path,
                },
                peer: &request.peer,
                user_agent: &agent,
            };
            if panel.store.record_session_audit(event).await.is_err() {
                eprintln!("failed to record session mismatch audit");
            }
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "SESSION_BINDING_MISMATCH",
                "Session network fingerprint changed, please login again",
            ));
        }
    }
    if settings
        .get("backend_mode_enabled")
        .is_some_and(|raw| raw == "true")
        && user.role != "admin"
    {
        return Err(handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Backend mode is active. User self-service is disabled.",
        ));
    }
    if let Err(remaining) = panel.rate_limiter.check(
        user.id,
        user.role == "admin",
        rate_scope,
        settings
            .get("panel_rate_limit_settings")
            .map(String::as_str),
    ) {
        let seconds = (remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0)).max(1);
        let mut response = error(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "Too many requests, please slow down and try again later",
        );
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from(seconds),
        );
        return Err(response);
    }
    Ok(Authenticated {
        user,
        settings,
        session_id: claims.sid,
    })
}

pub(super) fn authenticated_owner<'a>(
    state: &'a AppState,
    request: &'a Request,
) -> impl Future<Output = Result<Identity, Response>> + Send + use<'a> {
    let auth = authenticate_global_request(state, request);
    async move { Ok(auth.await?.user) }
}

fn authenticate_global_request<'a>(
    state: &'a AppState,
    request: &'a Request,
) -> impl Future<Output = Result<Authenticated, Response>> + Send + use<'a> {
    authenticate(state, request.into(), Scope::Global)
}

pub(super) async fn revoke_all_sessions(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    // Like Go, revoke local sessions first. A failed MCP update must be
    // visible to the caller and cannot bring those refreshes back to life.
    let local = panel.auth_state.revoke_user(auth.user.id);
    let grants = panel.store.revoke_user_grants(&auth.user).await;
    if local.is_err() || grants.is_err() {
        return handler_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            500,
            "Failed to revoke sessions",
        );
    }
    crate::auth_http::success(serde_json::json!({
        "message":"All sessions have been revoked. Please log in again."
    }))
}

pub(super) async fn unbind_identity(
    State(state): State<Arc<AppState>>,
    provider: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Response {
    use crate::auth_http::failure;
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    // No captured parameter on the static /email route. Authenticate first,
    // then reject it just like an unsupported or malformed provider name.
    let provider = provider.map(|Path(p)| p).unwrap_or_default();
    let changed = match panel.store.unbind_identity(&auth.user, &provider).await {
        Ok(outcome) => outcome,
        Err(ProfileError::InvalidProvider) => {
            return failure(
                StatusCode::BAD_REQUEST,
                "IDENTITY_PROVIDER_INVALID",
                "identity provider is invalid",
            );
        }
        Err(ProfileError::LastSignInMethod) => {
            return failure(
                StatusCode::CONFLICT,
                "IDENTITY_UNBIND_LAST_METHOD",
                "bind another sign-in method before unbinding this provider",
            );
        }
        Err(ProfileError::CredentialsChanged) => {
            return error(
                StatusCode::UNAUTHORIZED,
                "TOKEN_REVOKED",
                "Token has been revoked (password changed)",
            );
        }
        Err(ProfileError::OutcomeUnknown) => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                "identity removal outcome not confirmed",
            );
        }
        Err(_) => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                "service temporarily unavailable",
            );
        }
    };
    if changed.removed && panel.auth_state.revoke_user(changed.user.id).is_err() {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "refresh revocation not confirmed",
        );
    }
    profile_response(&changed.user, &changed.extras, &auth.settings, None)
}

pub(super) async fn bind_email(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let user = match crate::auth_http::email_binding::bind(panel, &auth.user, request).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    // Only a confirmed commit revokes refresh families. Access tokens and any
    // concurrent stale refreshes are also rejected by the credential version.
    if panel.auth_state.revoke_user(user.id).is_err() {
        eprintln!("Unable to clear local refresh sessions after email binding");
    }
    match panel.store.profile_extras_by_id(user.id).await {
        Ok(extras) => profile_response(&user, &extras, &auth.settings, None),
        Err(_) => handler_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            500,
            "Failed to load updated user profile",
        ),
    }
}

pub(super) async fn send_email_binding_code(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    match crate::auth_http::send_binding_code(panel, &auth.user, request).await {
        Ok(()) => Json(serde_json::json!({
            "code":0, "message":"success", "data":{"message":"Verification code sent successfully"}
        }))
        .into_response(),
        Err(response) => response,
    }
}

/// Headers are checked before any database work so an unauthenticated request
/// never reveals whether a database is reachable.
pub(super) async fn read_profile(State(state): State<Arc<AppState>>, request: Request) -> Response {
    // Copy only the small, Send-safe request facts before the first await: the
    // body type is not Sync, so borrowing the request across an await would make
    // the handler future non-Send.
    let is_me = request.uri().path().ends_with("/auth/me");
    let Authenticated { user, settings, .. } =
        match authenticate_global_request(&state, &request).await {
            Ok(auth) => auth,
            Err(response) => return response,
        };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let extras: ProfileExtras = match panel.store.profile_extras_by_id(user.id).await {
        Ok(extras) => extras,
        Err(_) => {
            return handler_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                500,
                "Failed to load user profile",
            );
        }
    };
    profile_response(
        &user,
        &extras,
        &settings,
        is_me.then_some(panel.run_mode.as_str()),
    )
}

fn profile_response(
    user: &Identity,
    extras: &ProfileExtras,
    settings: &BTreeMap<String, String>,
    run_mode: Option<&str>,
) -> Response {
    let data = match crate::profile::project(user, extras, settings, run_mode) {
        Ok(data) => data,
        Err(_) => {
            return handler_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                500,
                "Failed to build user profile",
            );
        }
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({"code":0,"message":"success","data":data})),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
struct ProfileInput {
    username: Option<String>,
    avatar_url: Option<String>,
    balance_notify_enabled: Option<bool>,
    balance_notify_threshold: Option<f64>,
}

pub(super) async fn update_profile(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let busy = || {
        handler_error(
            StatusCode::SERVICE_UNAVAILABLE,
            503,
            "Profile update unavailable",
        )
    };
    let Ok(slot) = panel.profile_writes.clone().try_acquire_owned() else {
        return busy();
    };
    let bytes = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        axum::body::to_bytes(request.into_body(), 256 * 1024),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return handler_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                413,
                "Request body exceeds limit",
            );
        }
        Err(_) => return handler_error(StatusCode::REQUEST_TIMEOUT, 408, "Request body timed out"),
    };
    let Ok(input) = serde_json::from_slice::<ProfileInput>(&bytes) else {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: malformed profile payload",
        );
    };
    if input
        .username
        .as_ref()
        .is_some_and(|name| name.chars().count() > 100 || name.contains('\0'))
        || input
            .balance_notify_threshold
            .is_some_and(|value| value >= 1_000_000_000_000.0)
    {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: profile field out of range",
        );
    }
    let (avatar, _slot) = if let Some(raw) = input.avatar_url {
        // The permit stays with the worker if the client disconnects during compression.
        match tokio::task::spawn_blocking(move || (crate::avatar::normalize(&raw), slot)).await {
            Ok((Ok(avatar), slot)) => (Some(avatar), slot),
            Ok((Err(error), _)) => {
                let (reason, message) = error.details();
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"code":400,"message":message,"reason":reason})),
                )
                    .into_response();
            }
            Err(_) => return busy(),
        }
    } else {
        (None, slot)
    };
    let patch = ProfilePatch {
        username: input.username.as_deref(),
        balance_notify_enabled: input.balance_notify_enabled,
        balance_notify_threshold: input.balance_notify_threshold,
        avatar: avatar.as_ref().map(Option::as_ref),
    };
    match panel.store.update_profile(auth.user.id, patch).await {
        Ok((user, extras)) => profile_response(&user, &extras, &auth.settings, None),
        Err(ProfileError::Missing) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"code":404,"message":"user not found","reason":"USER_NOT_FOUND"})),
        ).into_response(),
        Err(ProfileError::IdentityConflict) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"code":409,"message":"auth identity already belongs to another user","reason":"AUTH_IDENTITY_OWNERSHIP_CONFLICT"})),
        ).into_response(),
        Err(ProfileError::OutcomeUnknown) => handler_error(StatusCode::SERVICE_UNAVAILABLE, 503, "Profile update outcome not confirmed"),
        Err(_) => busy(),
    }
}

#[derive(serde::Deserialize)]
struct ChangePasswordInput {
    old_password: String,
    new_password: String,
}

pub(super) async fn change_password(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    use sub2api_auth::password::{MAX_GENERATION_BYTES, PasswordError};

    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let input: ChangePasswordInput = match crate::auth_http::body(request).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    if input.old_password.is_empty()
        || input.new_password.chars().count() < 6
        || input.new_password.len() > MAX_GENERATION_BYTES
    {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: password length is invalid",
        );
    }
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let unavailable = || {
        handler_error(
            StatusCode::SERVICE_UNAVAILABLE,
            503,
            "Password change unavailable",
        )
    };
    match panel
        .passwords
        .verify(
            input.old_password.as_bytes(),
            auth.user.password_hash.expose_secret(),
        )
        .await
    {
        Ok(true) => {}
        Ok(false) | Err(PasswordError::MalformedHash | PasswordError::InputTooLong) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"code":400,"message":"current password is incorrect","reason":"PASSWORD_INCORRECT"}))).into_response();
        }
        Err(_) => return unavailable(),
    }
    let Ok(hash) = panel.passwords.hash(input.new_password.as_bytes()).await else {
        return unavailable();
    };
    match panel.store.change_password(&auth.user, hash.expose_hash()).await {
        Ok(()) => Json(serde_json::json!({"code":0,"message":"success","data":{"message":"Password changed successfully"}})).into_response(),
        Err(ProfileError::CredentialsChanged) => error(
            StatusCode::UNAUTHORIZED, "TOKEN_REVOKED", "Token has been revoked (password changed)",
        ),
        Err(ProfileError::IdentityConflict) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"code":409,"message":"auth identity already belongs to another user","reason":"AUTH_IDENTITY_OWNERSHIP_CONFLICT"})),
        ).into_response(),
        Err(ProfileError::OutcomeUnknown) => handler_error(StatusCode::SERVICE_UNAVAILABLE, 503, "Password change outcome not confirmed"),
        Err(_) => unavailable(),
    }
}

pub(super) async fn read_platform_quotas(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    match panel.store.user_platform_quotas(auth.user.id).await {
        Ok(quotas) => Json(
            serde_json::json!({"code":0,"message":"success","data":{"platform_quotas":quotas}}),
        )
        .into_response(),
        Err(_) => handler_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            500,
            "Failed to load platform quotas",
        ),
    }
}

fn usage_bool(value: &str, message: &'static str) -> Result<Option<bool>, &'static str> {
    match value.trim() {
        "" => Ok(None),
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(Some(true)),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(Some(false)),
        _ => Err(message),
    }
}

fn usage_request_type(value: &str) -> Result<Option<i16>, &'static str> {
    let value = value.trim().to_ascii_lowercase();
    match value.as_str() {
        "" => Ok(None),
        "unknown" => Ok(Some(0)),
        "sync" => Ok(Some(1)),
        "stream" => Ok(Some(2)),
        "ws_v2" => Ok(Some(3)),
        "cyber" => Ok(Some(4)),
        "live" => Ok(Some(5)),
        _ => Err("invalid request_type, allowed values: unknown, sync, stream, ws_v2, cyber, live"),
    }
}

fn usage_billing_mode(value: &str) -> Result<Option<String>, &'static str> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if matches!(value, "token" | "per_request" | "image" | "video") {
        Ok(Some(value.to_owned()))
    } else {
        Err("Invalid billing_mode")
    }
}

fn usage_date(value: &str, field: &'static str) -> Result<Option<String>, &'static str> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let bytes = value.as_bytes();
    let exact_shape = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, byte)| i == 4 || i == 7 || byte.is_ascii_digit());
    if !exact_shape || chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").is_err() {
        return Err(match field {
            "start_date" => "Invalid start_date format, use YYYY-MM-DD",
            _ => "Invalid end_date format, use YYYY-MM-DD",
        });
    }
    Ok(Some(value.to_owned()))
}

fn usage_sort_by(value: Option<&str>) -> sub2api_store::usage_list::UsageSortBy {
    use sub2api_store::usage_list::UsageSortBy;

    match value
        .unwrap_or("created_at")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "created_at" => UsageSortBy::CreatedAt,
        "model" => UsageSortBy::Model,
        _ => UsageSortBy::Id,
    }
}

fn usage_sort_order(value: &str) -> sub2api_store::usage_list::UsageSortOrder {
    use sub2api_store::usage_list::UsageSortOrder;

    if value.trim().eq_ignore_ascii_case("asc") {
        UsageSortOrder::Asc
    } else {
        UsageSortOrder::Desc
    }
}

fn usage_args(request: &Request) -> Result<BTreeMap<String, String>, &'static str> {
    let raw = request.uri().query().unwrap_or_default();
    if raw.len() > 8192 {
        return Err("Query is too long");
    }
    let mut args = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
        args.entry(key.into_owned())
            .or_insert_with(|| value.into_owned());
    }
    Ok(args)
}

fn usage_filters(
    args: &BTreeMap<String, String>,
) -> Result<sub2api_store::usage_list::UsageFilters, &'static str> {
    let arg = |key: &str| args.get(key).map_or("", String::as_str);
    let api_key_id = if arg("api_key_id").trim().is_empty() {
        None
    } else {
        match arg("api_key_id").trim().parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return Err("Invalid api_key_id"),
        }
    };
    let group_id = match arg("group_id").trim() {
        "" => None,
        value => match value.parse::<i64>() {
            Ok(id) => Some(id).filter(|id| *id > 0),
            Err(_) => return Err("Invalid group_id"),
        },
    };
    let request_type = usage_request_type(arg("request_type"))?;
    let stream = if request_type.is_some() {
        None
    } else {
        usage_bool(arg("stream"), "Invalid stream value, use true or false")?
    };
    let native_compaction_v2 = usage_bool(
        arg("native_compaction_v2"),
        "Invalid native_compaction_v2 value, use true or false",
    )?;
    let billing_type = match arg("billing_type").trim() {
        "" => None,
        value => match value.parse::<i8>() {
            Ok(value) => Some(i16::from(value)),
            Err(_) => return Err("Invalid billing_type"),
        },
    };
    let billing_mode = usage_billing_mode(arg("billing_mode"))?;
    let start_date = usage_date(arg("start_date"), "start_date")?;
    let end_date = usage_date(arg("end_date"), "end_date")?;
    let timezone = args
        .get("timezone")
        .filter(|value| !value.is_empty())
        .cloned();
    Ok(sub2api_store::usage_list::UsageFilters {
        model: (!arg("model").trim().is_empty()).then(|| arg("model").trim().to_owned()),
        api_key_id,
        group_id,
        request_type,
        stream,
        native_compaction_v2,
        billing_type,
        billing_mode,
        start_date,
        end_date,
        timezone,
    })
}

/// List a page of the authenticated user's usage rows.
pub(super) async fn read_usage_list(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    use sub2api_store::usage_list::{MAX_PAGE_SIZE, UsagePageQuery};

    let auth = match authenticate(&state, (&request).into(), Scope::Heavy).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let args = match usage_args(&request) {
        Ok(args) => args,
        Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
    };
    if args.keys().any(|key| {
        !matches!(
            key.as_str(),
            "page"
                | "page_size"
                | "limit"
                | "model"
                | "api_key_id"
                | "group_id"
                | "request_type"
                | "stream"
                | "native_compaction_v2"
                | "billing_type"
                | "billing_mode"
                | "start_date"
                | "end_date"
                | "timezone"
                | "sort_by"
                | "sort_order"
        )
    }) {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Usage query filter is not supported yet",
        );
    }
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let arg = |key: &str| args.get(key).map_or("", String::as_str);
    let positive = |raw: &str| {
        if raw.bytes().all(|b| b.is_ascii_digit()) {
            raw.parse::<i64>().ok().filter(|n| *n > 0)
        } else {
            None
        }
    };
    let raw_size = match arg("page_size") {
        "" => arg("limit"),
        value => value,
    };
    let size = positive(raw_size)
        .filter(|n| *n <= MAX_PAGE_SIZE)
        .unwrap_or(20);
    let filters = match usage_filters(&args) {
        Ok(filters) => filters,
        Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
    };
    let sort_by = usage_sort_by(args.get("sort_by").map(String::as_str));
    let sort_order = usage_sort_order(arg("sort_order"));
    let page = positive(arg("page")).unwrap_or(1).min(i64::MAX / size);
    let query = UsagePageQuery {
        limit: size,
        offset: (page - 1) * size,
        filters,
        sort_by,
        sort_order,
    };
    match panel.store.user_usage_page(auth.user.id, query).await {
        Ok(page_data) => {
            let language = crate::available_groups::preferred_language(
                request
                    .headers()
                    .get("accept-language")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default(),
            );
            let Ok(items) = project_usage_items(page_data.items, &auth.user, &language) else {
                return handler_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    500,
                    "Failed to list usage records",
                );
            };
            let pages = ((page_data.total as f64 / size as f64).ceil() as i64).max(1);
            (
                StatusCode::OK,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({
                    "code": 0,
                    "message": "success",
                    "data": {
                        "items": items,
                        "total": page_data.total,
                        "page": page,
                        "page_size": size,
                        "pages": pages
                    }
                })),
            )
                .into_response()
        }
        Err(error) => usage_read_error(error, "Failed to list usage records"),
    }
}

fn usage_read_error(
    error: sub2api_store::usage_list::UsageListError,
    message: &'static str,
) -> Response {
    use sub2api_store::usage_list::UsageListError;

    match error {
        UsageListError::ApiKeyNotFound => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"code":404,"message":"api key not found","reason":"API_KEY_NOT_FOUND"})),
        )
            .into_response(),
        UsageListError::ForeignApiKey => handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Not authorized to access this API key's usage records",
        ),
        _ => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, message),
    }
}

pub(super) async fn read_daily_key_usage(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    request: Request,
) -> Response {
    use sub2api_store::usage_list::{
        MAX_DAILY_KEY_DAYS, UsageAnalytics, UsageFilters, UsageListError,
    };

    let auth = match authenticate(&state, (&request).into(), Scope::Heavy).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Ok(key) = path.parse::<i64>() else {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid API key ID");
    };
    let args = match usage_args(&request) {
        Ok(args) => args,
        Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
    };
    let raw_days = args.get("days").map_or("", String::as_str);
    let days = if raw_days.trim().is_empty() {
        30
    } else {
        match raw_days.parse::<i32>() {
            Ok(days) if (1..=MAX_DAILY_KEY_DAYS).contains(&days) => days,
            _ => {
                return handler_error(
                    StatusCode::BAD_REQUEST,
                    400,
                    "Invalid days, allowed range is 1-90",
                );
            }
        }
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let filters = UsageFilters {
        api_key_id: Some(key),
        timezone: args.get("timezone").cloned(),
        ..Default::default()
    };
    match panel
        .store
        .user_usage_analytics(auth.user.id, filters, "", UsageAnalytics::DailyKey(days))
        .await
    {
        Ok(data) => {
            Json(serde_json::json!({"code":0,"message":"success","data":data})).into_response()
        }
        Err(UsageListError::ForeignApiKey) => handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Not authorized to access this API key's usage",
        ),
        Err(error) => usage_read_error(error, "Failed to load API key daily usage"),
    }
}

pub(super) async fn read_usage_stats(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    read_usage_analytics(&state, request, UsageAnalyticsRoute::Stats).await
}

pub(super) async fn read_usage_trend(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    read_usage_analytics(&state, request, UsageAnalyticsRoute::Trend).await
}

pub(super) async fn read_usage_models(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    read_usage_analytics(&state, request, UsageAnalyticsRoute::Models).await
}

pub(super) async fn read_usage_snapshot(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    read_usage_analytics(&state, request, UsageAnalyticsRoute::Snapshot).await
}

fn usage_snapshot_flag(
    args: &BTreeMap<String, String>,
    key: &str,
    default: bool,
    error_message: &'static str,
) -> Result<bool, &'static str> {
    let raw = args.get(key).map_or("", String::as_str);
    if raw.trim().is_empty() {
        return Ok(default);
    }
    if raw != raw.trim() {
        return Err(error_message);
    }
    usage_bool(raw, error_message).map(|flag| flag.unwrap_or(default))
}

enum UsageAnalyticsRoute {
    Stats,
    Trend,
    Models,
    Snapshot,
}

async fn read_usage_analytics(
    state: &AppState,
    request: Request,
    route: UsageAnalyticsRoute,
) -> Response {
    use sub2api_store::usage_list::UsageAnalytics;

    let auth = match authenticate(state, (&request).into(), Scope::Heavy).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let args = match usage_args(&request) {
        Ok(args) => args,
        Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
    };
    let filters = match usage_filters(&args) {
        Ok(filters) => filters,
        Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let analytics = match route {
        UsageAnalyticsRoute::Stats => UsageAnalytics::Stats,
        UsageAnalyticsRoute::Trend => {
            UsageAnalytics::Trend(args.get("granularity").map_or("day", String::as_str))
        }
        UsageAnalyticsRoute::Models => {
            let source = args.get("model_source").map_or("", |value| value.trim());
            if !matches!(source, "" | "requested") {
                return handler_error(
                    StatusCode::BAD_REQUEST,
                    400,
                    "Invalid model_source, user usage only supports requested",
                );
            }
            UsageAnalytics::Models
        }
        UsageAnalyticsRoute::Snapshot => {
            let granularity = match args.get("granularity").map(|value| value.trim()) {
                Some("hour") => "hour",
                _ => "day",
            };
            let flags = [
                (
                    "include_trend",
                    true,
                    "Invalid include_trend value, use true or false",
                ),
                (
                    "include_model_stats",
                    true,
                    "Invalid include_model_stats value, use true or false",
                ),
                (
                    "include_group_stats",
                    false,
                    "Invalid include_group_stats value, use true or false",
                ),
            ];
            let mut enabled = [false; 3];
            for (enabled, (key, default, message)) in enabled.iter_mut().zip(flags) {
                match usage_snapshot_flag(&args, key, default, message) {
                    Ok(flag) => *enabled = flag,
                    Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
                }
            }
            let [include_trend, include_models, include_groups] = enabled;
            UsageAnalytics::Snapshot {
                granularity,
                include_trend,
                include_models,
                include_groups,
            }
        }
    };
    let period = args.get("period").map_or("", String::as_str);
    match panel
        .store
        .user_usage_analytics(auth.user.id, filters, period, analytics)
        .await
    {
        Ok(data) => {
            Json(serde_json::json!({"code":0,"message":"success","data":data})).into_response()
        }
        Err(error) => usage_read_error(error, "Failed to load usage statistics"),
    }
}

pub(super) async fn read_usage_overview(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate(&state, (&request).into(), Scope::Heavy).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    match panel.store.user_usage_overview(auth.user.id).await {
        Ok(data) => {
            Json(serde_json::json!({"code":0,"message":"success","data":data})).into_response()
        }
        Err(error) => usage_read_error(error, "Failed to load dashboard statistics"),
    }
}

pub(super) async fn read_batch_key_costs(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    use sub2api_store::usage_list::MAX_BATCH_KEY_IDS;

    #[derive(serde::Deserialize)]
    struct BatchKeyInput {
        api_key_ids: Vec<i64>,
    }

    let auth = match authenticate(&state, (&request).into(), Scope::Heavy).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let bytes = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        axum::body::to_bytes(request.into_body(), 16384),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return handler_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                413,
                "Request body exceeds limit",
            );
        }
        Err(_) => return handler_error(StatusCode::REQUEST_TIMEOUT, 408, "Request body timed out"),
    };
    let Ok(input) = serde_json::from_slice::<BatchKeyInput>(&bytes) else {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: api_key_ids must be an array of integers",
        );
    };
    if input.api_key_ids.len() > MAX_BATCH_KEY_IDS {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Too many API key IDs (maximum 100 allowed)",
        );
    }
    match panel
        .store
        .user_batch_key_costs(auth.user.id, &input.api_key_ids)
        .await
    {
        Ok(stats) => Json(serde_json::json!({"code":0,"message":"success","data":{"stats":stats}}))
            .into_response(),
        Err(error) => usage_read_error(error, "Failed to load API key usage statistics"),
    }
}

async fn authorize_user_error_view<'a>(
    state: &'a AppState,
    request: AuthRequest<'_>,
) -> Result<(&'a Panel, i64), Response> {
    let auth = authenticate(state, request, Scope::Heavy).await?;
    let panel = state.panel.as_ref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        )
    })?;
    let allowed = match panel.store.settings(Default::default()) {
        Ok(repo) => repo
            .get_value("allow_user_view_error_requests")
            .await
            .is_ok_and(|setting| setting.expose() == "true"),
        Err(_) => false,
    };
    if !allowed {
        return Err(handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Error requests view is disabled",
        ));
    }
    Ok((panel, auth.user.id))
}

fn error_page_query(
    args: &BTreeMap<String, String>,
) -> Result<sub2api_store::usage_list::errors::ErrorPageQuery<'_>, &'static str> {
    use sub2api_store::usage_list::{
        MAX_PAGE_SIZE,
        errors::{ErrorPageQuery, ErrorSortBy, MAX_ERROR_PAGE_SIZE},
    };

    let arg = |key: &str| args.get(key).map_or("", String::as_str);
    let positive = |raw: &str| {
        raw.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| raw.parse::<i64>().ok().filter(|number| *number > 0))
            .flatten()
    };
    let nonnegative = |key: &str, message: &'static str| match arg(key).trim() {
        "" => Ok(None),
        raw => raw
            .parse::<i64>()
            .ok()
            .filter(|number| *number >= 0)
            .map(Some)
            .ok_or(message),
    };
    let limit = match arg("page_size") {
        "" => arg("limit"),
        value => value,
    };
    let requested_size = positive(limit)
        .filter(|size| *size <= MAX_PAGE_SIZE)
        .unwrap_or(20);
    let sort_by = match arg("sort_by").trim().to_ascii_lowercase().as_str() {
        "model" => ErrorSortBy::Model,
        "status_code" => ErrorSortBy::StatusCode,
        _ => ErrorSortBy::CreatedAt,
    };
    Ok(ErrorPageQuery {
        page: positive(arg("page"))
            .unwrap_or(1)
            .min(i64::MAX / requested_size),
        page_size: requested_size.min(MAX_ERROR_PAGE_SIZE),
        start_date: usage_date(arg("start_date"), "start_date")?,
        end_date: usage_date(arg("end_date"), "end_date")?,
        timezone: arg("timezone"),
        model: arg("model").trim(),
        api_key_id: nonnegative("api_key_id", "Invalid api_key_id")?.filter(|number| *number > 0),
        status_code: nonnegative("status_code", "Invalid status_code")?,
        category: arg("category").trim(),
        sort_by,
        sort_order: usage_sort_order(arg("sort_order")),
    })
}

pub(super) async fn read_usage_errors(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let (panel, user_id) = match authorize_user_error_view(&state, (&request).into()).await {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    let args = match usage_args(&request) {
        Ok(args) => args,
        Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
    };
    let query = match error_page_query(&args) {
        Ok(query) => query,
        Err(message) => return handler_error(StatusCode::BAD_REQUEST, 400, message),
    };
    match panel.store.user_error_page(user_id, query).await {
        Ok(data) => {
            Json(serde_json::json!({"code":0,"message":"success","data":data})).into_response()
        }
        Err(error) => usage_read_error(error, "Failed to load error requests"),
    }
}

pub(super) async fn read_usage_error_detail(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    request: Request,
) -> Response {
    use sub2api_store::usage_list::UsageListError;

    let (panel, user_id) = match authorize_user_error_view(&state, (&request).into()).await {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    let Some(id) = path.trim().parse::<i64>().ok().filter(|id| *id > 0) else {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid id");
    };
    match panel.store.user_error_detail(user_id, id).await {
        Ok(data) => Json(serde_json::json!({"code":0,"message":"success","data":data})).into_response(),
        Err(UsageListError::MissingRecord) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"code":404,"message":"ops error log not found","reason":"OPS_ERROR_NOT_FOUND"})),
        ).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"code":500,"message":"Failed to load ops error log","reason":"OPS_ERROR_LOAD_FAILED"})),
        ).into_response(),
    }
}

/// Read a single usage log after checking that it belongs to the signed-in user.
pub(super) async fn read_usage_detail(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    request: Request,
) -> Response {
    use sub2api_store::usage_list::UsageListError;

    let auth = match authenticate(&state, (&request).into(), Scope::Heavy).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Ok(id) = path.parse::<i64>() else {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid usage ID");
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    match panel.store.user_usage_detail(auth.user.id, id).await {
        Ok(data) => (
            StatusCode::OK,
            Json(serde_json::json!({"code":0,"message":"success","data":data})),
        ).into_response(),
        Err(UsageListError::MissingRecord) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"code":404,"message":"usage log not found","reason":"USAGE_LOG_NOT_FOUND"})),
        ).into_response(),
        Err(UsageListError::ForeignRecord) => handler_error(StatusCode::FORBIDDEN, 403, "Not authorized to access this record"),
        Err(_) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "Failed to load usage record"),
    }
}

fn project_usage_items(
    items: Vec<sub2api_store::usage_list::UsageListItem>,
    user: &Identity,
    language: &str,
) -> Result<Vec<serde_json::Value>, ()> {
    use sub2api_store::{key_detail::KeyDetail, usage_list::MAX_PAGE_BYTES};

    if items.is_empty() {
        return Ok(Vec::new());
    }
    let mut user = crate::profile::shallow(user).map_err(|_| ())?;
    // Go hydrates the user without loading allowed-group edges for usage lists.
    user["allowed_groups"] = serde_json::Value::Null;
    let mut projected = Vec::with_capacity(items.len());
    let mut bytes = 0usize;
    for item in items {
        let mut data = item.data;
        let fields = data.as_object_mut().ok_or(())?;
        fields.insert("user".into(), user.clone());
        if let Some(json) = item.api_key {
            let key = KeyDetail {
                json,
                group_json: None,
            };
            fields.insert("api_key".into(), project_key_detail(key, None, language)?);
        }
        if let Some(group) = item.group {
            fields.insert(
                "group".into(),
                crate::available_groups::project(&group, language)?,
            );
        }
        if let Some(subscription) = item.subscription {
            fields.insert(
                "subscription".into(),
                project_usage_subscription(&subscription)?,
            );
        }
        bytes += serde_json::to_vec(&data).map_err(|_| ())?.len();
        if bytes > MAX_PAGE_BYTES {
            return Err(());
        }
        projected.push(data);
    }
    Ok(projected)
}

fn project_usage_subscription(raw: &str) -> Result<serde_json::Value, ()> {
    use serde_json::{Map, Value};

    let mut data: Map<String, Value> = serde_json::from_str(raw).map_err(|_| ())?;
    for field in ["daily_usage_usd", "weekly_usage_usd", "monthly_usage_usd"] {
        if !data.get(field).is_some_and(Value::is_number) {
            return Err(());
        }
    }
    for field in [
        "starts_at",
        "expires_at",
        "created_at",
        "updated_at",
        "daily_window_start",
        "weekly_window_start",
        "monthly_window_start",
    ] {
        let value = data.get_mut(field).ok_or(())?;
        if !value.is_null() {
            let utc = value
                .as_str()
                .and_then(|time| time.strip_suffix("+00:00"))
                .ok_or(())?;
            *value = Value::String(format!("{utc}Z"));
        }
    }
    Ok(Value::Object(data))
}

/// Read only the authenticated user's rate overrides; query parameters cannot
/// choose a user, and RPM overrides are not rate data.
pub(super) async fn read_group_rates(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    match panel.store.user_group_rates(auth.user.id).await {
        Ok(rates) => (
            StatusCode::OK,
            Json(serde_json::json!({"code":0,"message":"success","data":rates})),
        )
            .into_response(),
        Err(_) => handler_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            500,
            "Failed to load user group rates",
        ),
    }
}

pub(super) async fn read_available_groups(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    use sub2api_store::available_groups::AvailableGroupError;
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let groups = match panel.store.available_groups(auth.user.id).await {
        Ok(groups) => groups,
        Err(AvailableGroupError::MissingUser) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"code":404,"message":"user not found","reason":"USER_NOT_FOUND"}))).into_response(),
        Err(_) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    };
    let language = crate::available_groups::preferred_language(
        request
            .headers()
            .get("accept-language")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    );
    let result: Result<Vec<_>, _> = groups
        .iter()
        .map(|group| crate::available_groups::project(group, &language))
        .collect();
    match result {
        Ok(data) => (
            StatusCode::OK,
            Json(serde_json::json!({"code":0,"message":"success","data":data})),
        )
            .into_response(),
        Err(()) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    }
}

#[derive(serde::Deserialize)]
struct CreateKeyInput {
    name: String,
    group_id: Option<i64>,
    custom_key: Option<String>,
    ip_whitelist: Option<Vec<String>>,
    ip_blacklist: Option<Vec<String>>,
    quota: Option<f64>,
    expires_in_days: Option<i32>,
    rate_limit_5h: Option<f64>,
    rate_limit_1d: Option<f64>,
    rate_limit_7d: Option<f64>,
}

fn escaped_key_name(name: &str) -> String {
    let mut escaped = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '\'' => escaped.push_str("&#39;"),
            '"' => escaped.push_str("&#34;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

pub(super) async fn create_key(State(state): State<Arc<AppState>>, request: Request) -> Response {
    use std::{fmt::Write as _, time::Duration};
    use sub2api_store::key_create::{GeneratedKey, KeyCreateError};
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let bytes = match tokio::time::timeout(
        Duration::from_secs(2),
        axum::body::to_bytes(request.into_body(), 16384),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return handler_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                413,
                "Request body exceeds limit",
            );
        }
        Err(_) => return handler_error(StatusCode::REQUEST_TIMEOUT, 408, "Request body timed out"),
    };
    let Ok(input) = serde_json::from_slice::<CreateKeyInput>(&bytes) else {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: malformed key payload",
        );
    };
    let quota = input.quota.unwrap_or_default();
    let rates = [
        input.rate_limit_5h,
        input.rate_limit_1d,
        input.rate_limit_7d,
    ];
    if !quota.is_finite()
        || quota < 0.0
        || rates
            .into_iter()
            .flatten()
            .any(|v| !v.is_finite() || v < 0.0)
        || input
            .expires_in_days
            .is_some_and(|days| !(1..=36500).contains(&days))
        || input.name.is_empty()
        || input.name.len() > 400
        || input.name.contains('\0')
    {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: key name, quota, limits or expiration",
        );
    }
    if input
        .ip_whitelist
        .as_deref()
        .is_some_and(|rules| !crate::key_ip::valid_rules(rules))
        || input
            .ip_blacklist
            .as_deref()
            .is_some_and(|rules| !crate::key_ip::valid_rules(rules))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"code":400,"message":"Invalid IP or CIDR pattern","reason":"INVALID_IP_PATTERN"})),
        )
            .into_response();
    }
    let custom = input.custom_key.filter(|v| !v.is_empty());
    let is_custom = custom.is_some();
    let credential = zeroize::Zeroizing::new(if let Some(value) = custom {
        value
    } else {
        let mut random = [0u8; 32];
        if getrandom::fill(&mut random).is_err() {
            return handler_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                500,
                "Failed to generate API key",
            );
        }
        let mut credential = String::with_capacity(67);
        credential.push_str("sk-");
        for byte in random {
            write!(&mut credential, "{byte:02x}").expect("writing to String is infallible");
        }
        credential
    });
    let name = escaped_key_name(&input.name);
    let key = GeneratedKey {
        credential: &credential,
        escaped_name: &name,
        group_id: input.group_id,
        quota,
        expires_in_days: input.expires_in_days,
        ip_whitelist: input.ip_whitelist.as_deref(),
        ip_blacklist: input.ip_blacklist.as_deref(),
        rate_limits: rates,
    };
    let created = if is_custom {
        panel.store.create_custom_key(auth.user.id, key).await
    } else {
        panel.store.create_generated_key(auth.user.id, key).await
    };
    let detail = match created {
        Ok(detail) => detail,
        Err(KeyCreateError::Unavailable) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"code":400,"reason":"API_KEY_UNAVAILABLE","message":"unable to use this key, please choose another"}))).into_response(),
        Err(KeyCreateError::CollisionLimit) => return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({"code":429,"reason":"API_KEY_RATE_LIMITED","message":"too many failed attempts, please try again later"}))).into_response(),
        Err(KeyCreateError::Invalid) => return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid request: key name, quota, limits or expiration"),
        Err(KeyCreateError::MissingUser) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"code":404,"message":"user not found","reason":"USER_NOT_FOUND"}))).into_response(),
        Err(KeyCreateError::MissingGroup) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"code":404,"message":"group not found","reason":"GROUP_NOT_FOUND"}))).into_response(),
        Err(KeyCreateError::GroupDenied) => return (StatusCode::FORBIDDEN, Json(serde_json::json!({"code":403,"message":"user is not allowed to bind this group","reason":"GROUP_NOT_ALLOWED"}))).into_response(),
        Err(KeyCreateError::UnsupportedGroup) => return handler_error(StatusCode::NOT_IMPLEMENTED, 501, "Unsupported group type"),
        Err(KeyCreateError::HourlyLimit) => return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({"code":429,"message":"too many api keys created recently, please try again later","reason":"API_KEY_CREATE_RATE_LIMITED"}))).into_response(),
        Err(KeyCreateError::ActiveLimit) => return (StatusCode::FORBIDDEN, Json(serde_json::json!({"code":403,"message":"api key count limit reached, please delete unused keys first","reason":"API_KEY_COUNT_EXCEEDED"}))).into_response(),
        Err(KeyCreateError::OutcomeUnknown) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "Creation outcome could not be confirmed; reload key list"),
        Err(KeyCreateError::Store(_)) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    };
    let data = match project_key_detail(detail, None, "") {
        Ok(data) => data,
        Err(()) => {
            return handler_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                500,
                "Key was created but could not be displayed; reload key list",
            );
        }
    };
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"code":0,"message":"success","data":data})),
    )
        .into_response()
}

pub(super) async fn read_key_list(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    use sub2api_store::key_list::{KeyListQuery, KeySort, MAX_PAGE_SIZE};
    let raw = request.uri().query().unwrap_or_default();
    if raw.len() > 8192 {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Query is too long");
    }
    let mut args = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
        args.entry(key.into_owned())
            .or_insert_with(|| value.into_owned());
    }
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let arg = |key: &str| args.get(key).map_or("", String::as_str);
    let positive = |raw: &str| {
        if raw.bytes().all(|b| b.is_ascii_digit()) {
            raw.parse::<i64>().ok().filter(|n| *n > 0)
        } else {
            None
        }
    };
    let raw_size = match arg("page_size") {
        "" => arg("limit"),
        value => value,
    };
    let size = positive(raw_size)
        .filter(|n| *n <= MAX_PAGE_SIZE)
        .unwrap_or(20);
    let page = positive(arg("page")).unwrap_or(1).min(i64::MAX / size);
    let sort = match args
        .get("sort_by")
        .map_or("created_at", String::as_str)
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "group" => KeySort::Group,
        "name" => KeySort::Name,
        "status" => KeySort::Status,
        "expires_at" => KeySort::ExpiresAt,
        "last_used_at" => KeySort::LastUsedAt,
        "created_at" => KeySort::CreatedAt,
        // No live shared counters in this build: all current-concurrency ties use ID.
        _ => KeySort::Id,
    };
    let search = arg("search").trim();
    let mut end = search.len().min(100);
    while !search.is_char_boundary(end) {
        end -= 1;
    }
    let query = KeyListQuery {
        search: &search[..end],
        status: arg("status"),
        group_id: arg("group_id").parse::<i64>().ok(),
        sort,
        ascending: arg("sort_order").trim().eq_ignore_ascii_case("asc"),
        limit: size,
        offset: (page - 1) * size,
    };
    let result = match panel.store.owned_keys(auth.user.id, query).await {
        Ok(result) => result,
        Err(_) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    };
    let language = crate::available_groups::preferred_language(
        request
            .headers()
            .get("accept-language")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    );
    let items: Result<Vec<_>, _> = result
        .items
        .into_iter()
        .map(|detail| project_key_detail(detail, None, &language))
        .collect();
    let Ok(items) = items else {
        return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error");
    };
    let pages = (result.total / size + i64::from(result.total % size != 0)).max(1);
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"code":0,"message":"success","data":{"items":items,"total":result.total,"page":page,"page_size":size,"pages":pages}})),
    ).into_response()
}

#[derive(serde::Deserialize)]
struct UpdateKeyInput {
    name: Option<String>,
    status: Option<String>,
    quota: Option<f64>,
    reset_quota: Option<bool>,
    expires_at: Option<String>,
    group_id: Option<i64>,
    ip_whitelist: Option<Vec<String>>,
    ip_blacklist: Option<Vec<String>>,
    rate_limit_5h: Option<f64>,
    rate_limit_1d: Option<f64>,
    rate_limit_7d: Option<f64>,
    reset_rate_limit_usage: Option<bool>,
}

pub(super) async fn update_key(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use std::time::{Duration, SystemTime};
    use sub2api_store::key_update::{KeyPatch, KeyUpdateError};
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Ok(id) = id.parse::<i64>() else {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid key ID");
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let bytes = match tokio::time::timeout(
        Duration::from_secs(2),
        axum::body::to_bytes(request.into_body(), 16384),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return handler_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                413,
                "Request body exceeds limit",
            );
        }
        Err(_) => return handler_error(StatusCode::REQUEST_TIMEOUT, 408, "Request body timed out"),
    };
    let Ok(input) = serde_json::from_slice::<UpdateKeyInput>(&bytes) else {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: malformed key payload",
        );
    };
    let expiry = match input.expires_at.as_deref() {
        None => None,
        Some("") => Some(None),
        Some(value) => match chrono::DateTime::parse_from_rfc3339(value) {
            Ok(value) => Some(Some(SystemTime::from(value))),
            Err(_) => {
                return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid expires_at format");
            }
        },
    };
    let rates = [
        input.rate_limit_5h,
        input.rate_limit_1d,
        input.rate_limit_7d,
    ];
    if rates
        .into_iter()
        .flatten()
        .any(|rate| !rate.is_finite() || rate < 0.0)
    {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: rate limits must be finite and non-negative",
        );
    }
    if input
        .ip_whitelist
        .as_deref()
        .is_some_and(|rules| !crate::key_ip::valid_rules(rules))
        || input
            .ip_blacklist
            .as_deref()
            .is_some_and(|rules| !crate::key_ip::valid_rules(rules))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"code":400,"message":"Invalid IP or CIDR pattern","reason":"INVALID_IP_PATTERN"})),
        )
            .into_response();
    }
    let name = input
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(escaped_key_name);
    let reset_rate_usage = input.reset_rate_limit_usage.unwrap_or(false);
    let patch = KeyPatch {
        name: name.as_deref(),
        status: input.status.as_deref().filter(|s| !s.is_empty()),
        quota: input.quota,
        reset_quota: input.reset_quota.unwrap_or(false),
        group_id: input.group_id,
        ip_whitelist: input.ip_whitelist.as_deref(),
        ip_blacklist: input.ip_blacklist.as_deref(),
        rate_limits: rates,
        reset_rate_usage,
        expiry,
    };
    let result = match panel.store.update_owned_key(auth.user.id, id, patch).await {
        Ok(value) => value,
        Err(KeyUpdateError::Missing) => return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"code":404,"message":"api key not found","reason":"API_KEY_NOT_FOUND"})),
        ).into_response(),
        Err(KeyUpdateError::MissingGroup) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"code":404,"message":"group not found","reason":"GROUP_NOT_FOUND"}))).into_response(),
        Err(KeyUpdateError::GroupDenied) => return (StatusCode::FORBIDDEN, Json(serde_json::json!({"code":403,"message":"user is not allowed to bind this group","reason":"GROUP_NOT_ALLOWED"}))).into_response(),
        Err(KeyUpdateError::UnsupportedGroup) => return handler_error(StatusCode::NOT_IMPLEMENTED, 501, "Non-standard group binding is not supported in this build"),
        Err(KeyUpdateError::Invalid) => return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid request: key name, status or quota"),
        Err(KeyUpdateError::OutcomeUnknown) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "Update outcome could not be confirmed; reload key state"),
        Err(KeyUpdateError::Store(_) | KeyUpdateError::DataLimit) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    };
    let data = match project_key_detail(result, None, "") {
        Ok(data) => data,
        Err(()) => {
            return handler_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                500,
                "Key was updated but could not be displayed; reload key state",
            );
        }
    };
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"code":0,"message":"success","data":data})),
    )
        .into_response()
}

pub(super) async fn delete_key(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use sub2api_store::key_delete::KeyDeleteError;
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Ok(id) = id.parse::<i64>() else {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid key ID");
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    match panel.store.delete_owned_key(auth.user.id, id).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"code":0,"message":"success","data":{"message":"API key deleted successfully"}}))).into_response(),
        Err(KeyDeleteError::Missing) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"code":404,"message":"api key not found","reason":"API_KEY_NOT_FOUND"})),
        ).into_response(),
        Err(KeyDeleteError::OutcomeUnknown) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "Deletion outcome could not be confirmed; reload key state"),
        Err(KeyDeleteError::Store(_)) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    }
}

pub(super) async fn read_key_detail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    use sub2api_store::key_detail::KeyDetailError;
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Ok(id) = id.parse::<i64>() else {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid key ID");
    };
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let detail = match panel.store.owned_key_detail(auth.user.id, id).await {
        Ok(detail) => detail,
        // Do not distinguish non-owned IDs from deleted or missing IDs.
        Err(KeyDetailError::Missing) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"code":404,"message":"api key not found","reason":"API_KEY_NOT_FOUND"}))).into_response(),
        Err(_) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    };
    let language = crate::available_groups::preferred_language(
        request
            .headers()
            .get("accept-language")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    );
    let data = match project_key_detail(detail, Some(&auth.user), &language) {
        Ok(data) => data,
        Err(()) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    };
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"code":0, "message":"success", "data":data})),
    )
        .into_response()
}

fn project_key_detail(
    detail: sub2api_store::key_detail::KeyDetail,
    user: Option<&Identity>,
    language: &str,
) -> Result<serde_json::Value, ()> {
    use serde_json::{Map, Value};
    let mut data: Map<String, Value> = serde_json::from_str(&detail.json).map_err(|_| ())?;
    for field in ["ip_whitelist", "ip_blacklist"] {
        let rules: Option<Vec<Option<String>>> =
            serde_json::from_value(data.remove(field).ok_or(())?).map_err(|_| ())?;
        let rules = rules.map(|entries| {
            entries
                .into_iter()
                .map(Option::unwrap_or_default)
                .collect::<Vec<_>>()
        });
        data.insert(field.into(), serde_json::to_value(rules).map_err(|_| ())?);
    }
    for field in [
        "quota",
        "quota_used",
        "rate_limit_5h",
        "rate_limit_1d",
        "rate_limit_7d",
        "usage_5h",
        "usage_1d",
        "usage_7d",
    ] {
        if !data.get(field).is_some_and(Value::is_number) {
            return Err(());
        }
    }
    for (field, omit_null) in [
        ("created_at", false),
        ("updated_at", false),
        ("last_used_at", false),
        ("expires_at", false),
        ("window_5h_start", false),
        ("window_1d_start", false),
        ("window_7d_start", false),
        ("reset_5h_at", true),
        ("reset_1d_at", true),
        ("reset_7d_at", true),
    ] {
        let time = data.remove(field).ok_or(())?;
        match time {
            Value::Null if !omit_null => {
                data.insert(field.into(), Value::Null);
            }
            Value::Null => {}
            Value::String(time) => {
                let utc = time.strip_suffix("+00:00").ok_or(())?;
                data.insert(field.into(), Value::String(format!("{utc}Z")));
            }
            _ => return Err(()),
        }
    }
    if let Some(user) = user {
        data.insert(
            "user".into(),
            crate::profile::shallow(user).map_err(|_| ())?,
        );
    }
    if let Some(group) = detail.group_json {
        data.insert(
            "group".into(),
            crate::available_groups::project(&group, language)?,
        );
    }
    Ok(Value::Object(data))
}

fn sub2api_server_profile_keys() -> &'static [&'static str] {
    crate::profile::BINDING_SETTING_KEYS
}

#[allow(dead_code)]
fn settings_error_is_fatal(error: &SettingsError) -> bool {
    // Every settings read failure is fatal here; this documents that defaults
    // must never be invented for an authenticated profile.
    !matches!(error, SettingsError::NotFound)
}
