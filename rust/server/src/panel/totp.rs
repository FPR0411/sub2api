use super::{Scope, authenticate, peer_ip, user_agent};
use crate::AppState;
use axum::{
    Json,
    extract::{Request, State},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;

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
    let email_verification = auth
        .settings
        .get("email_verify_enabled")
        .is_some_and(|value| value == "true");
    let method = if auth.user.role != "admin" && email_verification {
        "email"
    } else {
        "password"
    };
    Json(json!({"code":0,"message":"success","data":{"method":method}})).into_response()
}
