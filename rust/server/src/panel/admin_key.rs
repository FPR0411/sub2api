use super::{
    error,
    totp::{authenticate_totp_request, require_step_up},
};
use crate::AppState;
use axum::{
    Json,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use sub2api_store::settings::{SettingsError, SettingsLimits};

const COMPLIANCE_VERSION: &str = "v2026.06.10";
const DOCUMENT_ZH: &str = "docs/legal/admin-compliance.zh.md";
const DOCUMENT_EN: &str = "docs/legal/admin-compliance.en.md";
const DOCUMENT_ROOT: &str = "https://github.com/Wei-Shaw/sub2api/blob/main/";

#[derive(Deserialize)]
struct Acknowledgement {
    version: String,
    #[serde(default)]
    accepted_at: Option<String>,
}

pub(crate) async fn revoke_legacy_admin_key(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    if request
        .headers()
        .get("x-api-key")
        .is_some_and(|value| !value.is_empty())
    {
        return error(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "仅 JWT 管理员可管理密钥",
        );
    }
    let auth = match authenticate_totp_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    if auth.user.role != "admin" {
        return error(StatusCode::FORBIDDEN, "FORBIDDEN", "Admin access required");
    }
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let unavailable = || {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Administrator key settings unavailable",
        )
    };
    let Ok(repository) = panel.store.settings(SettingsLimits::default()) else {
        return unavailable();
    };
    let ack_key = format!("admin_compliance_acknowledgement:{}", auth.user.id);
    let Ok(values) = repository.get_many(&[&ack_key, "step_up_enabled"]).await else {
        return unavailable();
    };
    let acknowledgement = values.get(&ack_key).filter(|raw| {
        serde_json::from_str::<Acknowledgement>(raw).is_ok_and(|ack| {
            ack.version == COMPLIANCE_VERSION
                && ack
                    .accepted_at
                    .as_deref()
                    .is_none_or(|at| chrono::DateTime::parse_from_rfc3339(at).is_ok())
        })
    });
    let Some(acknowledgement) = acknowledgement else {
        return (
            StatusCode::LOCKED,
            Json(json!({
                "code":"ADMIN_COMPLIANCE_ACK_REQUIRED",
                "message":"administrator compliance acknowledgement is required",
                "metadata":{
                    "version":COMPLIANCE_VERSION,
                    "document_path_zh":DOCUMENT_ZH,
                    "document_path_en":DOCUMENT_EN,
                    "document_url_zh":format!("{DOCUMENT_ROOT}{DOCUMENT_ZH}"),
                    "document_url_en":format!("{DOCUMENT_ROOT}{DOCUMENT_EN}"),
                }
            })),
        )
            .into_response();
    };
    let step_up_enabled = values.get("step_up_enabled") == Some("true");
    if step_up_enabled && let Err(response) = require_step_up(panel, &auth) {
        return response;
    }
    match repository
        .revoke_legacy_admin_key(&auth.user, acknowledgement, step_up_enabled)
        .await
    {
        Ok(()) => {
            Json(json!({"code":0,"message":"success","data":{"message":"Admin API key deleted"}}))
                .into_response()
        }
        Err(SettingsError::AuthorizationChanged) => error(
            StatusCode::CONFLICT,
            "ADMIN_AUTHORIZATION_CHANGED",
            "Administrator authorization changed",
        ),
        Err(_) => unavailable(),
    }
}
