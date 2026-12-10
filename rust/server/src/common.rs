//! Original common routes that do not need credentials or a database.
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};

/// `GET /setup/status` always reports a completed install in normal mode.
/// This project is not an installer: a first-run wizard is not implemented, so
/// the value is the original constant rather than a probe of incomplete state.
pub(super) async fn setup_status() -> Response {
    Json(serde_json::json!({
        "code": 0,
        "data": {"needs_setup": false, "step": "completed"}
    }))
    .into_response()
}

/// `POST /api/event_logging/batch` acknowledges without storing anything,
/// matching the original's empty 200 response.
pub(super) async fn event_logging_batch() -> Response {
    StatusCode::OK.into_response()
}
