//! Self-service announcements share the panel's global (not heavy) rate limit.
use super::*;
use axum::{
    Router,
    routing::{get, post},
};
use sub2api_store::self_announcements::AnnouncementError;

pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    router
        .route("/api/v1/announcements", get(list))
        .route("/api/v1/announcements/{id}/read", post(mark_read))
}

async fn list(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let query = request.uri().query().unwrap_or_default();
    let unread_only = form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "unread_only")
        .is_some_and(|(_, value)| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "y" | "on"
            )
        });
    match panel
        .store
        .user_announcements(auth.user.id, unread_only)
        .await
    {
        Ok(items) => crate::auth_http::success(serde_json::Value::Array(items)),
        Err(_) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    }
}

async fn mark_read(
    State(state): State<Arc<AppState>>,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(id) = path
        .ok()
        .and_then(|Path(raw)| raw.parse::<i64>().ok())
        .filter(|id| *id > 0)
    else {
        return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid announcement ID");
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    match panel.store.mark_announcement_read(auth.user.id, id).await {
        Ok(()) => crate::auth_http::success(serde_json::json!({"message":"ok"})),
        Err(AnnouncementError::NotFound) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "code":404, "reason":"ANNOUNCEMENT_NOT_FOUND", "message":"announcement not found"
            })),
        )
            .into_response(),
        Err(_) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    }
}
