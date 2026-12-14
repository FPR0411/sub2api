//! User-facing channel monitor reads. No probe or refresh routes.
use super::*;
use axum::{Router, routing::get};
use serde_json::json;
use sub2api_store::self_monitors::{Filter, MonitorError, View};

pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    let mut router = router
        .route("/api/v1/channel-monitors", get(list))
        .route("/api/v1/channel-monitors/{id}/status", get(detail));
    for (suffix, view) in [
        ("dimensions", View::Dimensions),
        ("snapshot", View::Snapshot),
        ("models", View::Models),
        ("matrix", View::Matrix),
        ("errors", View::Errors),
        ("users", View::Users),
    ] {
        router = router.route(
            &format!("/api/v1/channel-monitor-v2/{suffix}"),
            get(
                move |State(state): State<Arc<AppState>>, request: Request| {
                    serve(state, request, view)
                },
            ),
        );
    }
    router
}

async fn list(State(state): State<Arc<AppState>>, request: Request) -> Response {
    serve(state, request, View::List).await
}

async fn detail(
    State(state): State<Arc<AppState>>,
    id: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Response {
    let id = id
        .ok()
        .and_then(|Path(raw)| raw.parse::<i64>().ok())
        .filter(|n| *n > 0);
    serve(state, request, View::Status(id)).await
}

fn parse_filter(query: &str, view: View) -> Result<Filter, MonitorError> {
    if query.len() > 8192 {
        return Err(MonitorError::BadRequest("query too large".into()));
    }
    let mut filter = Filter::default();
    let mut range = None;
    let mut grouping = None;
    let mut count = 0;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "range" if range.is_none() => range = Some(value.into_owned()),
            "group_by" if grouping.is_none() => grouping = Some(value.into_owned()),
            "platform" | "model" | "group_id" => {
                for part in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    count += 1;
                    // Go's model dimension keys can contain a platform separator.
                    // Model filters stay in memory, never in PostgreSQL text parameters.
                    if count > 256 || (key == "platform" && part.contains('\0')) {
                        return Err(MonitorError::BadRequest("invalid monitor filter".into()));
                    }
                    match key.as_ref() {
                        "platform" => filter.platforms.push(part.to_owned()),
                        "model" => filter.models.push(part.to_owned()),
                        _ => filter.groups.push(
                            part.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                                MonitorError::BadRequest("invalid group_id".into())
                            })?,
                        ),
                    }
                }
            }
            _ => {}
        }
    }
    filter.range = range.unwrap_or_default();
    if view == View::Matrix {
        filter.group_by = grouping.unwrap_or_default();
    }
    Ok(filter)
}

async fn serve(state: Arc<AppState>, request: Request, view: View) -> Response {
    let v1 = matches!(view, View::List | View::Status(_));
    let scope = if v1 { Scope::Global } else { Scope::Heavy };
    let auth = match authenticate(&state, (&request).into(), scope).await {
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
    // Keep malformed inputs deferred until after the feature gate, like the Go route guard.
    let filter = if v1 {
        Ok(Filter::default())
    } else {
        parse_filter(request.uri().query().unwrap_or_default(), view)
    };
    let result = panel
        .store
        .read_monitor(auth.user.id, auth.user.role == "admin", view, filter)
        .await;
    let (status, reason, message) = match result {
        Ok(data) => return Json(json!({"code":0,"message":"success","data":data})).into_response(),
        Err(MonitorError::BadRequest(message)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"code":400,"message":message})),
            )
                .into_response();
        }
        Err(MonitorError::Disabled) => (
            StatusCode::FORBIDDEN,
            "CHANNEL_MONITOR_DISABLED",
            "channel monitor feature is disabled",
        ),
        Err(MonitorError::ModeMismatch) => (
            StatusCode::FORBIDDEN,
            "CHANNEL_MONITOR_MODE_MISMATCH",
            "channel monitor mode does not allow this operation",
        ),
        Err(MonitorError::NotFound) => (
            StatusCode::NOT_FOUND,
            "CHANNEL_MONITOR_NOT_FOUND",
            "channel monitor not found",
        ),
        Err(MonitorError::InvalidId) => (
            StatusCode::BAD_REQUEST,
            "INVALID_MONITOR_ID",
            "invalid monitor id",
        ),
        Err(_) => return handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    };
    (
        status,
        Json(json!({"code":status.as_u16(),"message":message,"reason":reason})),
    )
        .into_response()
}
