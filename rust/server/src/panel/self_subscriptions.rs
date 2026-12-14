//! Current-user subscription views (backend/internal/handler/subscription_handler.go).
use super::*;
use axum::{Router, routing::get};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use sub2api_store::self_subscriptions::SubscriptionRow;

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    All,
    Active,
    Progress,
    Summary,
}

pub(crate) fn routes(mut router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    for (path, view) in [
        ("/api/v1/subscriptions", View::All),
        ("/api/v1/subscriptions/active", View::Active),
        ("/api/v1/subscriptions/progress", View::Progress),
        ("/api/v1/subscriptions/summary", View::Summary),
    ] {
        router = router.route(path, get(move |state, request| read(state, request, view)));
    }
    router
}

async fn read(State(state): State<Arc<AppState>>, request: Request, view: View) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let language = crate::available_groups::preferred_language(
        request
            .headers()
            .get("accept-language")
            .and_then(|header| header.to_str().ok())
            .unwrap_or_default(),
    );
    let result = panel
        .store
        .self_subscriptions(auth.user.id, view != View::All)
        .await
        .map_err(|_| ())
        .and_then(|rows| project(rows, view, &language));
    match result {
        Ok(data) => crate::auth_http::success(data),
        Err(()) => handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error"),
    }
}

const WINDOWS: [&str; 3] = ["daily", "weekly", "monthly"];

fn project(rows: Vec<SubscriptionRow>, view: View, language: &str) -> Result<Value, ()> {
    let mut items = Vec::with_capacity(rows.len());
    let mut total_used = 0.0;
    for row in rows {
        let mut sub = project_usage_subscription(&row.subscription_json)?;
        if let Some(group) = &row.group_json {
            sub["group"] = crate::available_groups::project(group, language)?;
        } else if view == View::Progress {
            // GetProgress skips subscriptions whose group can no longer be loaded.
            continue;
        }
        // The Go progress handler reloads the original row, not the normalized
        // DTO. Compute progress first to preserve that distinction in one query.
        let progress = if view == View::Progress {
            Some(progress_item(&sub, &row)?)
        } else {
            None
        };
        normalize(&mut sub, &row);
        if let Some(progress) = progress {
            items.push(json!({"subscription":sub,"progress":progress}));
        } else if view == View::Summary {
            total_used += sub["monthly_usage_usd"].as_f64().ok_or(())?;
            items.push(summary_item(&sub, row.expires_at)?);
        } else {
            items.push(sub);
        }
    }
    if view == View::Summary {
        if !total_used.is_finite() {
            return Err(());
        }
        Ok(json!({
            "active_count":items.len(), "total_used_usd":total_used, "subscriptions":items
        }))
    } else {
        Ok(Value::Array(items))
    }
}

fn normalize(sub: &mut Value, row: &SubscriptionRow) {
    if sub["status"] == "active" && row.expires_at <= row.as_of {
        sub["status"] = json!("expired");
    }
    for (name, reset) in WINDOWS.into_iter().zip(row.resets_at) {
        let Some(reset) = reset else { continue };
        let renewable = if name == "daily" {
            !row.one_time_daily
        } else {
            reset < row.expires_at
        };
        if renewable && reset <= row.as_of {
            sub[format!("{name}_window_start")] = Value::Null;
            sub[format!("{name}_usage_usd")] = json!(0.0);
        }
    }
}

fn progress_item(sub: &Value, row: &SubscriptionRow) -> Result<Value, ()> {
    let remaining = row.expires_at.duration_since(row.as_of).unwrap_or_default();
    let mut result = json!({
        "id":sub["id"], "group_name":sub["group"]["name"], "expires_at":sub["expires_at"],
        "expires_in_days":remaining.as_nanos().div_ceil(86_400_000_000_000)
    });
    for (name, reset) in WINDOWS.into_iter().zip(row.resets_at) {
        let Some(reset) = reset else { continue };
        let Some(limit) = sub["group"][format!("{name}_limit_usd")]
            .as_f64()
            .filter(|limit| *limit > 0.0)
        else {
            continue;
        };
        let used = sub[format!("{name}_usage_usd")].as_f64().ok_or(())?;
        let resets_at = if name == "daily" && row.one_time_daily {
            sub["expires_at"].clone()
        } else {
            json!(DateTime::<Utc>::from(reset).to_rfc3339_opts(SecondsFormat::AutoSi, true))
        };
        result[name] = json!({
            "limit_usd":limit, "used_usd":used, "remaining_usd":(limit-used).max(0.0),
            "percentage":(used/limit*100.0).min(100.0),
            "window_start":sub[format!("{name}_window_start")], "resets_at":resets_at,
            "resets_in_seconds":reset.duration_since(row.as_of).unwrap_or_default().as_secs()
        });
    }
    Ok(result)
}

fn summary_item(sub: &Value, expires_at: SystemTime) -> Result<Value, ()> {
    let mut item = json!({
        "id":sub["id"], "group_id":sub["group_id"], "status":sub["status"],
        "group_name":sub["group"]["name"].as_str().unwrap_or_default()
    });
    if sub["expires_at"] != "0001-01-01T00:00:00Z" {
        item["expires_at"] =
            json!(DateTime::<Utc>::from(expires_at).to_rfc3339_opts(SecondsFormat::Secs, true));
    }
    // Go's summary uses omitempty on both usage and limit fields.
    for name in WINDOWS {
        let used = sub[format!("{name}_usage_usd")].as_f64().ok_or(())?;
        if used != 0.0 {
            item[format!("{name}_used_usd")] = json!(used);
        }
        let key = format!("{name}_limit_usd");
        if let Some(limit) = sub["group"][&key].as_f64().filter(|limit| *limit != 0.0) {
            item[key] = json!(limit);
        }
    }
    Ok(item)
}
