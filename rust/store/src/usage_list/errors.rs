//! User-visible projections of the original ops error records.
use super::{MAX_PAGE_BYTES, UsageListError, begin_usage_analytics};
use crate::{LocalStore, database_error};
use serde_json::{Value, json};
use tokio_postgres::Row;

const ERROR_FIELDS: &str = r#"
    e.id,
    RTRIM(RTRIM(to_char(e.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US'),'0'),'.') || 'Z' AS created_at,
    COALESCE(NULLIF(e.requested_model,''),e.model,'') AS model,
    COALESCE(e.inbound_endpoint,'') AS inbound_endpoint,
    COALESCE(e.upstream_status_code,e.status_code,0) AS status_code,
    e.error_phase,e.error_type,
    COALESCE(e.platform,'') AS platform,
    COALESCE(e.error_message,'') AS message,
    COALESCE(ak.name,'') AS key_name,(ak.deleted_at IS NOT NULL) AS key_deleted,
    host(e.client_ip) AS client_ip,g.name AS group_name,e.request_type,e.stream,e.user_agent"#;

const ERROR_RELATIONS: &str = "FROM public.ops_error_logs e
    LEFT JOIN public.groups g ON g.id=e.group_id
    LEFT JOIN public.api_keys ak ON ak.id=e.api_key_id AND ak.user_id=e.user_id";

impl LocalStore {
    pub async fn user_error_detail(&self, user_id: i64, id: i64) -> Result<Value, UsageListError> {
        let (_admitted, mut lease) = self.usage_client().await?;
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = begin_usage_analytics(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                None,
                self.limits.statement_timeout,
            )
            .await?;
            let limit = MAX_PAGE_BYTES as i32;
            let row = tx
                .query_opt(
                    &format!(
                        r#"SELECT {ERROR_FIELDS}, e.upstream_status_code,
                           CASE WHEN octet_length(COALESCE(e.error_body,'')) <= $3
                                THEN COALESCE(e.error_body,'') END AS error_body
                           {ERROR_RELATIONS} WHERE e.id=$1 AND e.user_id=$2"#
                    ),
                    &[&id, &user_id, &limit],
                )
                .await
                .map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            let row = row.ok_or(UsageListError::MissingRecord)?;
            let mut data = project_error(&row);
            let body: Option<&str> = row.get("error_body");
            data["error_body"] = json!(body.ok_or(UsageListError::DataLimit)?);
            if let Some(status) = row.get::<_, Option<i32>>("upstream_status_code") {
                data["upstream_status_code"] = json!(status);
            }
            if serde_json::to_vec(&data)
                .map_err(|_| UsageListError::DataLimit)?
                .len()
                > MAX_PAGE_BYTES
            {
                return Err(UsageListError::DataLimit);
            }
            Ok(data)
        })
        .await
        .map_err(|_| UsageListError::Timeout)?;
        lease.clean = matches!(
            result,
            Ok(_) | Err(UsageListError::MissingRecord | UsageListError::DataLimit)
        );
        result
    }
}

fn category(phase: &str, error_type: &str) -> &'static str {
    match (phase, error_type) {
        ("auth", _) => "auth",
        ("routing", _) => "service_unavailable",
        ("account_auth" | "upstream" | "network", _) => "upstream",
        ("internal", _) => "internal",
        ("request", "rate_limit_error") => "rate_limit",
        ("request", "billing_error" | "subscription_error") => "quota",
        ("request", "invalid_request_error") => "invalid_request",
        ("request", "cyber_policy") => "cyber",
        _ => "other",
    }
}

fn project_error(row: &Row) -> Value {
    let mut data = json!({
        "id": row.get::<_, i64>("id"),
        "created_at": row.get::<_, &str>("created_at"),
        "model": row.get::<_, &str>("model"),
        "inbound_endpoint": row.get::<_, &str>("inbound_endpoint"),
        "status_code": row.get::<_, i32>("status_code"),
        "category": category(row.get("error_phase"),row.get("error_type")),
        "platform": row.get::<_, &str>("platform"),
        "message": row.get::<_, &str>("message"),
        "key_name": row.get::<_, &str>("key_name"),
        "key_deleted": row.get::<_, bool>("key_deleted"),
        "stream": row.get::<_, bool>("stream"),
    });
    for name in ["client_ip", "group_name", "user_agent"] {
        if let Some(value) = row
            .get::<_, Option<&str>>(name)
            .filter(|text| !text.is_empty())
        {
            data[name] = json!(value);
        }
    }
    if let Some(request_type) = row.get::<_, Option<i16>>("request_type") {
        data["request_type"] = json!(request_type);
    }
    data
}
