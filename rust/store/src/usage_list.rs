//! Owner-scoped, bounded usage-log pagination.
use crate::{
    LocalStore, QuarantinedClient, StoreError, available_groups::GROUP_FIELDS, database_error,
    key_detail::KEY_FIELDS,
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio_postgres::IsolationLevel;

pub const MAX_PAGE_SIZE: i64 = 1000;
pub const MAX_PAGE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UsageSortBy {
    CreatedAt,
    Model,
    Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UsageSortOrder {
    Asc,
    Desc,
}

#[derive(Clone, Debug)]
pub struct UsagePageQuery {
    pub limit: i64,
    pub offset: i64,
    pub model: Option<String>,
    pub api_key_id: Option<i64>,
    pub group_id: Option<i64>,
    pub request_type: Option<i16>,
    pub stream: Option<bool>,
    pub native_compaction_v2: Option<bool>,
    pub billing_type: Option<i16>,
    pub billing_mode: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub timezone: Option<String>,
    pub sort_by: UsageSortBy,
    pub sort_order: UsageSortOrder,
}

pub struct UsagePage {
    pub items: Vec<UsageListItem>,
    pub total: i64,
}

pub struct UsageListItem {
    pub data: Value,
    pub api_key: Option<String>,
    pub group: Option<String>,
    pub subscription: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum UsageListError {
    #[error("api key not found")]
    ApiKeyNotFound,
    #[error("the selected API key belongs to another user")]
    ForeignApiKey,
    #[error("usage log not found")]
    MissingRecord,
    #[error("usage record belongs to another user")]
    ForeignRecord,
    #[error("usage page exceeds resource limit")]
    DataLimit,
    #[error("usage read timed out")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    pub async fn user_usage_page(
        &self,
        user_id: i64,
        query: UsagePageQuery,
    ) -> Result<UsagePage, UsageListError> {
        if user_id <= 0 || !(1..=MAX_PAGE_SIZE).contains(&query.limit) || query.offset < 0 {
            return Err(UsageListError::DataLimit);
        }
        let _admitted = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            list(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                query,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| UsageListError::Timeout)?;
        // Expected filter rejections commit the read-only transaction before returning.
        lease.clean = matches!(
            &result,
            Ok(_) | Err(UsageListError::ApiKeyNotFound | UsageListError::ForeignApiKey)
        );
        result
    }
    /// Distinguish a missing row from a foreign row using only its owner ID.
    pub async fn user_usage_detail(&self, user_id: i64, id: i64) -> Result<Value, UsageListError> {
        let _admitted = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            detail(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                id,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| UsageListError::Timeout)?;
        lease.clean = matches!(
            &result,
            Ok(_) | Err(UsageListError::MissingRecord | UsageListError::ForeignRecord)
        );
        result
    }
}

async fn detail(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    id: i64,
    statement_timeout: Duration,
) -> Result<Value, UsageListError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    tx.query_one(
        "SELECT set_config('statement_timeout',$1,true)",
        &[&format!("{}ms", statement_timeout.as_millis())],
    )
    .await
    .map_err(database_error)?;
    let owner = tx
        .query_opt("SELECT user_id FROM public.usage_logs WHERE id=$1", &[&id])
        .await
        .map_err(database_error)?
        .map(|row| row.get::<_, i64>(0));
    if owner != Some(user_id) {
        tx.commit().await.map_err(database_error)?;
        return Err(if owner.is_some() {
            UsageListError::ForeignRecord
        } else {
            UsageListError::MissingRecord
        });
    }
    let row = tx
        .query_one(
            &format!(
                r#"SELECT {USAGE_FIELDS}, {RESPONSE_MODEL_FIELDS}
                   FROM public.usage_logs record
                   LEFT JOIN LATERAL (
                     SELECT features_config -> 'expose_response_model' = 'true'::jsonb AS expose_response_model
                     FROM public.channels WHERE id=record.channel_id
                   ) channel ON true
                   WHERE record.id=$1 AND record.user_id=$2"#
            ),
            &[&id, &user_id],
        )
        .await
        .map_err(database_error)?;
    let item = project_usage_row(&row);
    if serde_json::to_vec(&item)
        .map_err(|_| UsageListError::DataLimit)?
        .len()
        > MAX_PAGE_BYTES
    {
        return Err(UsageListError::DataLimit);
    }
    tx.commit().await.map_err(database_error)?;
    Ok(item)
}

async fn list(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    query: UsagePageQuery,
    statement_timeout: Duration,
) -> Result<UsagePage, UsageListError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    tx.query_one(
        "SELECT set_config('statement_timeout',$1,true), set_config('TimeZone','UTC',true)",
        &[&format!("{}ms", statement_timeout.as_millis())],
    )
    .await
    .map_err(database_error)?;
    if let Some(id) = query.api_key_id {
        // Only read the owner. Disabled keys are still valid filters; tombstones are not.
        let owner = tx
            .query_opt(
                "SELECT user_id FROM public.api_keys WHERE id=$1 AND deleted_at IS NULL",
                &[&id],
            )
            .await
            .map_err(database_error)?
            .map(|row| row.try_get::<_, i64>(0).map_err(database_error))
            .transpose()?;
        let denied = match owner {
            None => Some(UsageListError::ApiKeyNotFound),
            Some(owner) if owner != user_id => Some(UsageListError::ForeignApiKey),
            Some(_) => None,
        };
        if let Some(denied) = denied {
            tx.commit().await.map_err(database_error)?;
            return Err(denied);
        }
    }

    // Count and page must use identical predicates, always including the caller.
    const FILTERS: &str = "FROM public.usage_logs WHERE user_id=$1 \
        AND ($2::text IS NULL OR COALESCE(NULLIF(BTRIM(requested_model),''),model)=$2) \
        AND ($3::bigint IS NULL OR api_key_id=$3) \
        AND ($4::bigint IS NULL OR group_id=$4) \
        AND ($5::smallint IS NULL OR request_type=$5 \
            OR ($5=1 AND request_type=0 AND stream=FALSE AND openai_ws_mode=FALSE) \
            OR ($5=2 AND request_type=0 AND stream=TRUE AND openai_ws_mode=FALSE) \
            OR ($5=3 AND request_type=0 AND openai_ws_mode=TRUE)) \
        AND ($6::boolean IS NULL OR stream=$6) \
        AND ($7::boolean IS NULL OR native_compaction_v2=$7) \
        AND ($8::smallint IS NULL OR billing_type=$8) \
        AND ($9::text IS NULL OR billing_mode=$9 \
            OR ($9='image' AND (billing_mode IS NULL OR billing_mode='') AND COALESCE(image_count,0)>0) \
            OR ($9='token' AND (billing_mode IS NULL OR billing_mode='') AND COALESCE(image_count,0)<=0)) \
        AND ($10::text IS NULL OR public.usage_logs.created_at >= \
            (($10::text::date)::timestamp AT TIME ZONE COALESCE( \
                (SELECT name FROM pg_timezone_names WHERE name=$12::text), 'Asia/Shanghai'))) \
        AND ($11::text IS NULL OR public.usage_logs.created_at < \
            (((($11::text::date)+1)::timestamp) AT TIME ZONE COALESCE( \
                (SELECT name FROM pg_timezone_names WHERE name=$12::text), 'Asia/Shanghai')))";
    let sort_order = match query.sort_order {
        UsageSortOrder::Asc => "ASC",
        UsageSortOrder::Desc => "DESC",
    };
    let sort_value = match query.sort_by {
        UsageSortBy::CreatedAt => "created_at",
        UsageSortBy::Model => "COALESCE(NULLIF(BTRIM(requested_model),''),model)",
        UsageSortBy::Id => "id",
    };
    let total: i64 = tx
        .query_one(
            &format!("SELECT COUNT(*) {FILTERS}"),
            &[
                &user_id,
                &query.model,
                &query.api_key_id,
                &query.group_id,
                &query.request_type,
                &query.stream,
                &query.native_compaction_v2,
                &query.billing_type,
                &query.billing_mode,
                &query.start_date,
                &query.end_date,
                &query.timezone,
            ],
        )
        .await
        .map_err(database_error)?
        .get(0);
    let rows = tx
        .query(
            &format!(
                r#"WITH page AS MATERIALIZED (
                    SELECT {USAGE_FIELDS}, {sort_value} AS sort_value
                    {FILTERS} ORDER BY sort_value {sort_order}, id {sort_order} LIMIT $13 OFFSET $14
                 ), related AS MATERIALIZED (
                    SELECT page.*, k.payload AS key_json, g.payload AS group_json,
                           s.payload AS subscription_json,
                           (k.id IS NOT NULL AND k.payload IS NULL)
                               OR (g.id IS NOT NULL AND g.payload IS NULL) AS relation_too_large,
                           c.features_config -> 'expose_response_model' = 'true'::jsonb AS expose_response_model
                    FROM page
                    LEFT JOIN public.channels c ON c.id=page.channel_id
                    LEFT JOIN LATERAL (
                        SELECT id, CASE WHEN COALESCE(octet_length(ip_whitelist::text),0)::bigint
                                             + COALESCE(octet_length(ip_blacklist::text),0) <= 65536
                                   THEN to_jsonb(key_data)::text END AS payload
                        FROM (SELECT {KEY_FIELDS} FROM public.api_keys
                              WHERE id=page.api_key_id AND user_id=page.user_id AND deleted_at IS NULL) key_data
                    ) k ON true
                    LEFT JOIN LATERAL (
                        SELECT id, CASE WHEN octet_length(description)::bigint + COALESCE(octet_length(i18n::text),0)
                                             + COALESCE(octet_length(video_model_prices::text),0)
                                             + COALESCE(octet_length(reasoning_effort_mappings::text),0) <= 65536
                                   THEN to_jsonb(group_data)::text END AS payload
                        FROM (SELECT {GROUP_FIELDS} FROM public.groups g
                              WHERE g.id=page.group_id AND g.deleted_at IS NULL) group_data
                    ) g ON true
                    LEFT JOIN LATERAL (
                       SELECT to_jsonb(subscription_data)::text AS payload
                       FROM (SELECT id,user_id,group_id,starts_at,expires_at,status,
                                    daily_window_start,weekly_window_start,monthly_window_start,
                                    daily_usage_usd::float8,weekly_usage_usd::float8,monthly_usage_usd::float8,
                                    created_at,updated_at
                             FROM public.user_subscriptions
                             WHERE id=page.subscription_id AND user_id=page.user_id AND deleted_at IS NULL) subscription_data
                    ) s ON true
                 ), sized AS (
                    SELECT NOT bool_or(relation_too_large)
                           AND sum(COALESCE(octet_length(key_json),0)::bigint + COALESCE(octet_length(group_json),0)
                                   + COALESCE(octet_length(subscription_json),0)) <= $15::bigint AS fits
                    FROM related
                 )
                 SELECT related.id, related.user_id, related.api_key_id, related.account_id, related.request_id,
                        related.model, related.requested_model, related.group_id, related.subscription_id,
                        related.input_tokens, related.output_tokens, related.cache_creation_tokens, related.cache_read_tokens,
                        related.cache_creation_5m_tokens, related.cache_creation_1h_tokens,
                        related.cache_creation_30m_tokens, related.cache_creation_12h_tokens,
                        related.input_cost, related.output_cost, related.cache_creation_cost, related.cache_read_cost,
                        related.total_cost, related.actual_cost, related.rate_multiplier, related.billing_type,
                        related.request_type, related.stream, related.openai_ws_mode, related.native_compaction_v2,
                        related.duration_ms, related.first_token_ms, related.long_context_billing_applied,
                        related.image_count, related.image_size, related.image_input_size, related.image_output_size,
                        related.image_input_tokens, related.image_input_cost, related.image_output_tokens,
                        related.image_output_cost, related.image_size_source, related.image_size_breakdown,
                        related.user_agent, related.ip_address, related.service_tier, related.reasoning_effort,
                        related.requested_reasoning_effort, related.inbound_endpoint, related.cache_ttl_overridden,
                        related.session_id, related.billing_mode, related.created_at, sized.fits,
                        CASE WHEN sized.fits THEN related.key_json END AS key_json,
                        CASE WHEN sized.fits THEN related.group_json END AS group_json,
                        CASE WHEN sized.fits THEN related.subscription_json END AS subscription_json,
                        {RESPONSE_MODEL_FIELDS}
                 FROM related CROSS JOIN sized ORDER BY sort_value {sort_order}, id {sort_order}"#
            ),
            &[
                &user_id,
                &query.model,
                &query.api_key_id,
                &query.group_id,
                &query.request_type,
                &query.stream,
                &query.native_compaction_v2,
                &query.billing_type,
                &query.billing_mode,
                &query.start_date,
                &query.end_date,
                &query.timezone,
                &query.limit,
                &query.offset,
                &(MAX_PAGE_BYTES as i64),
            ],
        )
        .await
        .map_err(database_error)?;
    let mut items = Vec::with_capacity(rows.len());
    let mut bytes = 0usize;
    for row in rows {
        if !row.get::<_, bool>("fits") {
            return Err(UsageListError::DataLimit);
        }
        let api_key: Option<String> = row.get("key_json");
        let group: Option<String> = row.get("group_json");
        let subscription: Option<String> = row.get("subscription_json");
        let item = project_usage_row(&row);
        bytes = bytes.saturating_add(
            serde_json::to_vec(&item)
                .map_err(|_| UsageListError::DataLimit)?
                .len(),
        );
        if bytes > MAX_PAGE_BYTES {
            return Err(UsageListError::DataLimit);
        }
        items.push(UsageListItem {
            data: item,
            api_key,
            group,
            subscription,
        });
    }
    tx.commit().await.map_err(database_error)?;
    Ok(UsagePage { items, total })
}

const USAGE_FIELDS: &str = r#"id,user_id,api_key_id,account_id,request_id,model,requested_model,
    channel_id,upstream_response_model,upstream_model,
    group_id,subscription_id,input_tokens,output_tokens,cache_creation_tokens,
    cache_read_tokens,cache_creation_5m_tokens,cache_creation_1h_tokens,
    cache_creation_30m_tokens,cache_creation_12h_tokens,
    input_cost::float8 AS input_cost,output_cost::float8 AS output_cost,
    cache_creation_cost::float8 AS cache_creation_cost,cache_read_cost::float8 AS cache_read_cost,
    total_cost::float8 AS total_cost,actual_cost::float8 AS actual_cost,
    rate_multiplier::float8 AS rate_multiplier,billing_type,request_type,stream,openai_ws_mode,
    native_compaction_v2,duration_ms,first_token_ms,long_context_billing_applied,
    COALESCE(image_count,0)::bigint AS image_count,image_size,image_input_size,image_output_size,image_input_tokens,
    image_input_cost::float8 AS image_input_cost,image_output_tokens,
    image_output_cost::float8 AS image_output_cost,image_size_source,
    image_size_breakdown::text AS image_size_breakdown,user_agent,ip_address,
    service_tier,reasoning_effort,requested_reasoning_effort,
    inbound_endpoint,cache_ttl_overridden,session_id,billing_mode,
    RTRIM(RTRIM(to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US'),'0'),'.') || 'Z' AS created_at"#;

const RESPONSE_MODEL_FIELDS: &str = r#"CASE WHEN expose_response_model THEN upstream_response_model END AS response_model_candidate,
    CASE WHEN expose_response_model THEN upstream_model END AS upstream_model_candidate,
    COALESCE(expose_response_model,false) AS expose_response_model"#;

fn project_usage_row(row: &tokio_postgres::Row) -> Value {
    let raw_model: String = row.get("model");
    let requested_model: Option<String> = row.get("requested_model");
    let model = requested_model
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(&raw_model);
    let raw_request_type = row.get::<_, i16>("request_type");
    let raw_stream = row.get::<_, bool>("stream");
    let raw_ws_mode = row.get::<_, bool>("openai_ws_mode");
    let (request_type, stream, openai_ws_mode) = match raw_request_type {
        1 => ("sync", false, false),
        2 => ("stream", true, false),
        3 => ("ws_v2", true, true),
        4 => ("cyber", raw_stream, raw_ws_mode),
        5 => ("live", raw_stream, raw_ws_mode),
        _ if raw_ws_mode => ("ws_v2", true, true),
        _ if raw_stream => ("stream", true, false),
        _ => ("sync", false, false),
    };
    let requested_reasoning_effort = row
        .get::<_, Option<String>>("requested_reasoning_effort")
        .and_then(|value| {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_owned())
        });
    let reasoning_effort =
        requested_reasoning_effort.or_else(|| row.get::<_, Option<String>>("reasoning_effort"));
    let image_size_breakdown = row
        .get::<_, Option<String>>("image_size_breakdown")
        .and_then(|raw| serde_json::from_str::<std::collections::HashMap<String, i64>>(&raw).ok())
        .filter(|values| !values.is_empty())
        .map(|values| json!(values))
        .unwrap_or(Value::Null);
    let mut item = json!({
        "id": row.get::<_, i64>("id"),
        "user_id": row.get::<_, i64>("user_id"),
        "api_key_id": row.get::<_, i64>("api_key_id"),
        "account_id": row.get::<_, i64>("account_id"),
        "request_id": row.get::<_, Option<String>>("request_id").unwrap_or_default(),
        "model": model,
        "group_id": row.get::<_, Option<i64>>("group_id"),
        "subscription_id": row.get::<_, Option<i64>>("subscription_id"),
        "input_tokens": row.get::<_, i32>("input_tokens"),
        "output_tokens": row.get::<_, i32>("output_tokens"),
        "cache_creation_tokens": row.get::<_, i32>("cache_creation_tokens"),
        "cache_read_tokens": row.get::<_, i32>("cache_read_tokens"),
        "cache_creation_5m_tokens": row.get::<_, i32>("cache_creation_5m_tokens"),
        "cache_creation_1h_tokens": row.get::<_, i32>("cache_creation_1h_tokens"),
        "cache_creation_30m_tokens": row.get::<_, i32>("cache_creation_30m_tokens"),
        "cache_creation_12h_tokens": row.get::<_, i32>("cache_creation_12h_tokens"),
    });
    item.as_object_mut()
        .expect("JSON object created above")
        .extend(
            json!({
                "input_cost": row.get::<_, f64>("input_cost"),
                "output_cost": row.get::<_, f64>("output_cost"),
                "cache_creation_cost": row.get::<_, f64>("cache_creation_cost"),
                "cache_read_cost": row.get::<_, f64>("cache_read_cost"),
                "total_cost": row.get::<_, f64>("total_cost"),
                "actual_cost": row.get::<_, f64>("actual_cost"),
                "rate_multiplier": row.get::<_, f64>("rate_multiplier"),
                "long_context_billing_applied": row.get::<_, bool>("long_context_billing_applied"),
                "billing_type": row.get::<_, i16>("billing_type"),
                "request_type": request_type,
                "stream": stream,
                "openai_ws_mode": openai_ws_mode,
                "native_compaction_v2": row.get::<_, bool>("native_compaction_v2"),
                "duration_ms": row.get::<_, Option<i32>>("duration_ms"),
                "first_token_ms": row.get::<_, Option<i32>>("first_token_ms"),
            })
            .as_object()
            .unwrap()
            .clone(),
        );
    item.as_object_mut()
        .expect("JSON object created above")
        .extend(
            json!({
                "image_count": row.get::<_, i64>("image_count"),
                "image_size": row.get::<_, Option<String>>("image_size"),
                "image_input_size": row.get::<_, Option<String>>("image_input_size"),
                "image_output_size": row.get::<_, Option<String>>("image_output_size"),
                "image_input_tokens": row.get::<_, i32>("image_input_tokens"),
                "image_input_cost": row.get::<_, f64>("image_input_cost"),
                "image_output_tokens": row.get::<_, i32>("image_output_tokens"),
                "image_output_cost": row.get::<_, f64>("image_output_cost"),
                "image_size_source": row.get::<_, Option<String>>("image_size_source"),
                "image_size_breakdown": image_size_breakdown,
                "media_type": Value::Null,
                "user_agent": row.get::<_, Option<String>>("user_agent"),
                "cache_ttl_overridden": row.get::<_, bool>("cache_ttl_overridden"),
                "created_at": row.get::<_, String>("created_at"),
            })
            .as_object()
            .unwrap()
            .clone(),
        );
    let object = item.as_object_mut().expect("JSON object created above");
    for (field, value) in [
        ("service_tier", row.get::<_, Option<String>>("service_tier")),
        ("reasoning_effort", reasoning_effort),
        (
            "inbound_endpoint",
            row.get::<_, Option<String>>("inbound_endpoint"),
        ),
        ("ip_address", row.get::<_, Option<String>>("ip_address")),
        ("session_id", row.get::<_, Option<String>>("session_id")),
        ("billing_mode", row.get::<_, Option<String>>("billing_mode")),
    ] {
        if let Some(value) = value {
            object.insert(field.to_owned(), json!(value));
        }
    }
    if row.get::<_, bool>("expose_response_model") {
        let response_model: Option<String> = row.get("response_model_candidate");
        let upstream_model: Option<String> = row.get("upstream_model_candidate");
        let final_model = [
            response_model.as_deref(),
            upstream_model.as_deref(),
            Some(&raw_model),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty());
        if let Some(final_model) = final_model.filter(|value| *value != model) {
            object.insert("response_model".to_owned(), json!(final_model));
        }
    }
    item
}
