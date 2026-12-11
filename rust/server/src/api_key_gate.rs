//! Real database API-key gate for the experimental `/v1/chat/completions` route.
//! This replaces the static configured-key check when a panel database is present,
//! but the upstream is still the explicit loopback mock; it is not a production
//! relay claim. Errors use the original middleware string envelope.
use crate::AppState;
use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use sub2api_store::{
    StoreError,
    api_key::{ApiKeyAuth, ApiKeyError, MAX_API_KEY_CREDENTIAL_BYTES},
};

pub(super) enum Gate {
    /// No panel database is configured: the legacy static-key path still applies.
    NoPanel,
    /// The key passed every stored-status/expiry/quota check. Key identity is not
    /// yet propagated because the mock relay performs no billing or settlement;
    /// a real settlement path must carry `key_id`/`user_id` instead of dropping them.
    Allowed,
    Denied(Box<Response>),
}

fn fail(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({"code":code,"message":message})),
    )
        .into_response()
}

fn failed(error: ApiKeyError) -> Response {
    match error {
        ApiKeyError::Missing | ApiKeyError::InvalidInput => fail(
            StatusCode::UNAUTHORIZED,
            "INVALID_API_KEY",
            "Invalid API key",
        ),
        // The original maps an auth-store overload to an explicit retryable error.
        ApiKeyError::Timeout | ApiKeyError::DataLimit => fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "API_KEY_AUTH_OVERLOADED",
            "API key authentication is temporarily unavailable",
        ),
        ApiKeyError::Store(StoreError::Busy | StoreError::AcquireTimeout) => fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "API_KEY_AUTH_OVERLOADED",
            "API key authentication is temporarily unavailable",
        ),
        ApiKeyError::Store(_) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "Failed to validate API key",
        ),
    }
}

/// Go extracts Bearer first, then `x-api-key`, then `x-goog-api-key`.
fn credential(headers: &HeaderMap) -> Result<String, Response> {
    if headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.len() > 8192)
        || headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.len() > MAX_API_KEY_CREDENTIAL_BYTES)
        || headers
            .get("x-goog-api-key")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.len() > MAX_API_KEY_CREDENTIAL_BYTES)
    {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "INVALID_API_KEY",
            "Invalid API key",
        ));
    }
    let mut value = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            let (scheme, token) = raw.split_once(' ')?;
            scheme
                .eq_ignore_ascii_case("Bearer")
                .then(|| token.trim().to_owned())
        })
        .filter(|token| !token.is_empty())
        .unwrap_or_default();
    if value.is_empty() {
        value = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
    }
    if value.is_empty() {
        value = headers
            .get("x-goog-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
    }
    if value.is_empty() {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "API_KEY_REQUIRED",
            "API key is required in Authorization header (Bearer scheme), x-api-key header, or x-goog-api-key header",
        ));
    }
    if value.len() > MAX_API_KEY_CREDENTIAL_BYTES {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "INVALID_API_KEY",
            "Invalid API key",
        ));
    }
    Ok(value)
}

/// Query-string credentials are deprecated by the original with a distinct 400.
fn reject_query_key(query: Option<&str>) -> Result<(), Response> {
    let Some(query) = query else {
        return Ok(());
    };
    let deprecated = query.split('&').any(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        matches!(key, "key" | "api_key") && !value.trim().is_empty()
    });
    if deprecated {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "api_key_in_query_deprecated",
            "API key in query parameter is deprecated. Please use Authorization header instead.",
        ));
    }
    Ok(())
}

/// Status, expiry, quota and effective rate-window decisions, in the original order.
fn policy(found: &ApiKeyAuth, now: SystemTime, peer: Option<IpAddr>) -> Result<(), Response> {
    if !matches!(
        found.status.as_str(),
        "active" | "expired" | "quota_exhausted"
    ) {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "API_KEY_DISABLED",
            "API key is disabled",
        ));
    }
    if !super::key_ip::permits(
        peer,
        found.ip_whitelist_json.as_deref(),
        found.ip_blacklist_json.as_deref(),
    ) {
        let client = peer.map_or_else(
            || "unknown".to_owned(),
            |addr| addr.to_canonical().to_string(),
        );
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code":"ACCESS_DENIED", "message":format!("Access denied. Your IP is {client}")
            })),
        )
            .into_response());
    }
    if found.user_status != "active" {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "USER_INACTIVE",
            "User account is not active",
        ));
    }
    if found.expires_at.is_some_and(|expires| expires <= now) || found.status == "expired" {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "API_KEY_EXPIRED",
            "API key 已过期",
        ));
    }
    if found.status == "quota_exhausted" || quota_exhausted(found) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "code": "API_KEY_QUOTA_EXHAUSTED",
                "message": "API key 额度已用完"
            })),
        )
            .into_response());
    }
    for (limit, usage, start, window, message) in [
        (
            found.rate_limit_5h.as_deref(),
            found.usage_5h.as_str(),
            found.window_5h_start,
            Duration::from_secs(5 * 60 * 60),
            "api key 5小时限额已用完",
        ),
        (
            found.rate_limit_1d.as_deref(),
            found.usage_1d.as_str(),
            found.window_1d_start,
            Duration::from_secs(24 * 60 * 60),
            "api key 日限额已用完",
        ),
        (
            found.rate_limit_7d.as_deref(),
            found.usage_7d.as_str(),
            found.window_7d_start,
            Duration::from_secs(7 * 24 * 60 * 60),
            "api key 7天限额已用完",
        ),
    ] {
        if window_limit_reached(limit, usage, start, window, now) {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error":{"type":"rate_limit_exceeded","message":message}})),
            )
                .into_response());
        }
    }
    Ok(())
}

fn window_limit_reached(
    limit: Option<&str>,
    usage: &str,
    start: Option<SystemTime>,
    window: Duration,
    now: SystemTime,
) -> bool {
    let expired = match start {
        None => true,
        Some(start) => start.checked_add(window).is_some_and(|end| end <= now),
    };
    if expired {
        return false;
    }
    let Some(limit) = limit.and_then(|value| value.parse::<f64>().ok()) else {
        return false;
    };
    limit > 0.0 && usage.parse::<f64>().is_ok_and(|used| used >= limit)
}

fn quota_exhausted(found: &ApiKeyAuth) -> bool {
    match (&found.quota, found.quota_used.parse::<f64>()) {
        (Some(quota), Ok(used)) => quota
            .parse::<f64>()
            .is_ok_and(|limit| limit > 0.0 && used >= limit),
        _ => false,
    }
}

pub(super) async fn check(
    state: &AppState,
    headers: &HeaderMap,
    query: Option<&str>,
    peer: Option<IpAddr>,
) -> Gate {
    let Some(panel) = state.panel.as_ref() else {
        // No database configured: the legacy static configured-key path still applies.
        return Gate::NoPanel;
    };
    if let Err(response) = reject_query_key(query) {
        return Gate::Denied(Box::new(response));
    }
    let credential = match credential(headers) {
        Ok(value) => value,
        Err(response) => return Gate::Denied(Box::new(response)),
    };
    match panel.store.api_key_auth(&credential).await {
        Ok(found) => {
            let now = SystemTime::now();
            match policy(&found, now, peer) {
                Ok(()) => Gate::Allowed,
                Err(response) => Gate::Denied(Box::new(response)),
            }
        }
        Err(failure) => Gate::Denied(Box::new(failed(failure))),
    }
}

#[allow(dead_code)]
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}
