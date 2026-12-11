//! User-visible projections of the original ops error records.
use super::{MAX_PAGE_BYTES, UsageListError, UsageSortOrder, begin_usage_analytics};
use crate::{LocalStore, database_error};
use serde_json::{Value, json};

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

pub enum ErrorSortBy {
    CreatedAt,
    Model,
    StatusCode,
}

pub const MAX_ERROR_PAGE_SIZE: i64 = 100;

pub struct ErrorPageQuery<'a> {
    pub page: i64,
    pub page_size: i64,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub timezone: &'a str,
    pub model: &'a str,
    pub api_key_id: Option<i64>,
    pub status_code: Option<i64>,
    pub category: &'a str,
    pub sort_by: ErrorSortBy,
    pub sort_order: UsageSortOrder,
}

const LIST_WHERE: &str = r#"WHERE e.user_id=$1
    AND (COALESCE(e.status_code,0) >= 400 OR e.error_type='cyber_policy')
    AND NOT COALESCE(e.is_count_tokens,false)
    AND ($2::text IS NULL OR e.created_at >= ($2::text::date::timestamp AT TIME ZONE tz.name))
    AND ($3::text IS NULL OR e.created_at < (($3::text::date+1)::timestamp AT TIME ZONE tz.name))
    AND ($5::text IS NULL OR COALESCE(e.requested_model,e.model,'') ILIKE $5)
    AND ($6::bigint IS NULL OR e.api_key_id=$6)
    AND ($7::bigint IS NULL OR COALESCE(e.upstream_status_code,e.status_code,0)=$7)
    AND (cardinality($8::text[])=0 OR e.error_phase=ANY($8))
    AND (cardinality($9::text[])=0 OR e.error_type=ANY($9))"#;
const LIST_ZONE: &str = "CROSS JOIN (SELECT COALESCE(
    (SELECT name FROM pg_timezone_names WHERE name=$4::text), current_setting('sub2api.server_timezone')) AS name) tz";

impl LocalStore {
    pub async fn user_error_page(
        &self,
        user_id: i64,
        query: ErrorPageQuery<'_>,
    ) -> Result<Value, UsageListError> {
        if user_id <= 0
            || !(1..=MAX_ERROR_PAGE_SIZE).contains(&query.page_size)
            || query.page <= 0
            || query.page > i64::MAX / query.page_size
        {
            return Err(UsageListError::DataLimit);
        }
        let (_admitted, mut lease) = self.usage_client().await?;
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = begin_usage_analytics(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                None,
                self.limits.statement_timeout,
                self.server_timezone(),
            )
            .await?;
            let data = error_page(&tx, user_id, query).await?;
            tx.commit().await.map_err(database_error)?;
            Ok(data)
        })
        .await
        .map_err(|_| UsageListError::Timeout)?;
        lease.clean = result.is_ok();
        result
    }

    pub async fn user_error_detail(&self, user_id: i64, id: i64) -> Result<Value, UsageListError> {
        let (_admitted, mut lease) = self.usage_client().await?;
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = begin_usage_analytics(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                None,
                self.limits.statement_timeout,
                self.server_timezone(),
            )
            .await?;
            let limit = MAX_PAGE_BYTES as i32;
            let row = tx
                .query_opt(
                    &format!(
                        r#"SELECT CASE WHEN octet_length(to_jsonb(record)::text) <= $3
                                       THEN to_jsonb(record)::text END AS record
                            FROM (SELECT {ERROR_FIELDS}, e.upstream_status_code, COALESCE(e.error_body,'') AS error_body
                                  {ERROR_RELATIONS} WHERE e.id=$1 AND e.user_id=$2) record"#
                    ),
                    &[&id, &user_id, &limit],
                )
                .await
                .map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            let row = row.ok_or(UsageListError::MissingRecord)?;
            decode_error(row.get("record"))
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

async fn error_page(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    query: ErrorPageQuery<'_>,
) -> Result<Value, UsageListError> {
    use tokio_postgres::types::ToSql;

    let (phases, types): (&[&str], &[&str]) = match query.category {
        "auth" => (&["auth"], &[]),
        "service_unavailable" => (&["routing"], &[]),
        "upstream" => (&["account_auth", "upstream", "network"], &[]),
        "internal" => (&["internal"], &[]),
        "rate_limit" => (&[], &["rate_limit_error"]),
        "quota" => (&[], &["billing_error", "subscription_error"]),
        "invalid_request" => (&[], &["invalid_request_error"]),
        "cyber" => (&["request"], &["cyber_policy"]),
        _ => (&[], &[]),
    };
    let pattern = (!query.model.is_empty()).then(|| {
        format!(
            "%{}%",
            query
                .model
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    });
    let offset = (query.page - 1) * query.page_size;
    let limit = MAX_PAGE_BYTES as i64;
    let params: [&(dyn ToSql + Sync); 12] = [
        &user_id,
        &query.start_date,
        &query.end_date,
        &query.timezone,
        &pattern,
        &query.api_key_id,
        &query.status_code,
        &phases,
        &types,
        &query.page_size,
        &offset,
        &limit,
    ];
    let total: i64 = tx
        .query_one(
            &format!("SELECT count(*) FROM public.ops_error_logs e {LIST_ZONE} {LIST_WHERE}"),
            &params[..9],
        )
        .await
        .map_err(database_error)?
        .get(0);
    let column = match query.sort_by {
        ErrorSortBy::CreatedAt => "e.created_at",
        ErrorSortBy::Model => "COALESCE(NULLIF(BTRIM(e.requested_model),''),e.model)",
        ErrorSortBy::StatusCode => "COALESCE(e.upstream_status_code,e.status_code,0)",
    };
    let direction = match query.sort_order {
        UsageSortOrder::Asc => "ASC",
        UsageSortOrder::Desc => "DESC",
    };
    let rows = tx.query(
        &format!(r#"WITH page AS MATERIALIZED (
                       SELECT {ERROR_FIELDS}, row_number() OVER (ORDER BY {column} {direction}, e.id {direction}) AS ordinal
                       {ERROR_RELATIONS} {LIST_ZONE} {LIST_WHERE}
                       ORDER BY {column} {direction}, e.id {direction} LIMIT $10 OFFSET $11
                   ), encoded AS MATERIALIZED (
                       SELECT ordinal,to_jsonb(page)-'ordinal' AS record FROM page
                   )
                   SELECT CASE WHEN (SELECT COALESCE(sum(octet_length(record::text)),0) FROM encoded) <= $12
                               THEN record::text END AS record
                   FROM encoded ORDER BY ordinal"#),
        &params,
    ).await.map_err(database_error)?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let record: Option<&str> = row.get("record");
        items.push(decode_error(record)?);
    }
    let pages = (total / query.page_size + i64::from(total % query.page_size != 0)).max(1);
    let page = json!({"items": items, "total": total, "page": query.page, "page_size": query.page_size, "pages": pages});
    if serde_json::to_vec(&page)
        .map_err(|_| UsageListError::DataLimit)?
        .len()
        > MAX_PAGE_BYTES
    {
        return Err(UsageListError::DataLimit);
    }
    Ok(page)
}

fn decode_error(raw: Option<&str>) -> Result<Value, UsageListError> {
    let mut record: Value = serde_json::from_str(raw.ok_or(UsageListError::DataLimit)?)
        .map_err(|_| UsageListError::DataLimit)?;
    let kind = category(
        record["error_phase"].as_str().unwrap_or_default(),
        record["error_type"].as_str().unwrap_or_default(),
    );
    let fields = record
        .as_object_mut()
        .expect("error records are SQL objects");
    fields.remove("error_phase");
    fields.remove("error_type");
    fields.retain(|key, value| match key.as_str() {
        "client_ip" | "group_name" | "user_agent" => {
            value.as_str().is_some_and(|text| !text.is_empty())
        }
        "request_type" | "upstream_status_code" => !value.is_null(),
        _ => true,
    });
    fields.insert("category".into(), json!(kind));
    Ok(record)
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
