//! Owner-scoped, bounded usage-log pagination.
use crate::{
    LocalStore, QuarantinedClient, StoreError, available_groups::GROUP_FIELDS, database_error,
    key_detail::KEY_FIELDS,
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio_postgres::IsolationLevel;

pub mod errors;
mod platform_quotas;

pub const MAX_PAGE_SIZE: i64 = 1000;
pub const MAX_PAGE_BYTES: usize = 1024 * 1024;
pub const MAX_BATCH_KEY_IDS: usize = 100;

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
    pub filters: UsageFilters,
    pub sort_by: UsageSortBy,
    pub sort_order: UsageSortOrder,
}

#[derive(Clone, Debug, Default)]
pub struct UsageFilters {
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
}

impl UsageFilters {
    fn params<'a>(
        &'a self,
        user_id: &'a i64,
    ) -> [&'a (dyn tokio_postgres::types::ToSql + Sync); 12] {
        [
            user_id,
            &self.model,
            &self.api_key_id,
            &self.group_id,
            &self.request_type,
            &self.stream,
            &self.native_compaction_v2,
            &self.billing_type,
            &self.billing_mode,
            &self.start_date,
            &self.end_date,
            &self.timezone,
        ]
    }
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

pub enum UsageAnalytics<'a> {
    Stats,
    Trend(&'a str),
    DailyKey(i32),
    Models,
    Snapshot {
        granularity: &'a str,
        include_trend: bool,
        include_models: bool,
        include_groups: bool,
    },
}

impl LocalStore {
    async fn usage_client(
        &self,
    ) -> Result<(tokio::sync::OwnedSemaphorePermit, QuarantinedClient), UsageListError> {
        let admitted = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        Ok((admitted, lease))
    }

    pub async fn user_usage_page(
        &self,
        user_id: i64,
        query: UsagePageQuery,
    ) -> Result<UsagePage, UsageListError> {
        if user_id <= 0 || !(1..=MAX_PAGE_SIZE).contains(&query.limit) || query.offset < 0 {
            return Err(UsageListError::DataLimit);
        }
        let (_admitted, mut lease) = self.usage_client().await?;
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            list(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                query,
                self.limits.statement_timeout,
                self.server_timezone(),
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
    pub async fn user_usage_analytics(
        &self,
        user_id: i64,
        filters: UsageFilters,
        period: &str,
        analytics: UsageAnalytics<'_>,
    ) -> Result<Value, UsageListError> {
        if user_id <= 0 {
            return Err(UsageListError::DataLimit);
        }
        let (_admitted, mut lease) = self.usage_client().await?;
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            usage_analytics(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                filters,
                period,
                analytics,
                self.limits.statement_timeout,
                self.server_timezone(),
            ),
        )
        .await
        .map_err(|_| UsageListError::Timeout)?;
        lease.clean = matches!(
            &result,
            Ok(_) | Err(UsageListError::ApiKeyNotFound | UsageListError::ForeignApiKey)
        );
        result
    }

    pub async fn server_utc_offset(&self) -> Result<String, UsageListError> {
        let (_admitted, mut lease) = self.usage_client().await?;
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = begin_usage_analytics(
                lease.object.as_mut().expect("owned until drop"),
                0,
                None,
                self.limits.statement_timeout,
                self.server_timezone(),
            ).await?;
            let row = tx.query_one(
                "SELECT EXTRACT(EPOCH FROM (NOW() AT TIME ZONE $1::text - NOW() AT TIME ZONE 'UTC'))::int",
                &[&self.server_timezone()],
            ).await.map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            let offset = row.get::<_, i32>(0);
            let magnitude = offset.unsigned_abs();
            let sign = if offset < 0 { '-' } else { '+' };
            Ok(format!("{sign}{:02}:{:02}", magnitude / 3600, (magnitude % 3600) / 60))
        }).await.map_err(|_| UsageListError::Timeout)?;
        lease.clean = result.is_ok();
        result
    }

    pub async fn user_batch_key_costs(
        &self,
        user_id: i64,
        key_ids: &[i64],
    ) -> Result<Value, UsageListError> {
        if user_id <= 0 || key_ids.len() > MAX_BATCH_KEY_IDS {
            return Err(UsageListError::DataLimit);
        }
        if key_ids.is_empty() {
            return Ok(json!({}));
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
            let rows = tx.query(
                r#"WITH clock AS (
                       SELECT transaction_timestamp() AS now_at,
                              transaction_timestamp() AT TIME ZONE current_setting('sub2api.server_timezone') AS local_now
                   ), bounds AS (
                       SELECT now_at,
                              (local_now - interval '30 days') AT TIME ZONE current_setting('sub2api.server_timezone') AS first_at,
                              date_trunc('day',local_now) AT TIME ZONE current_setting('sub2api.server_timezone') AS today_at
                       FROM clock
                   )
                   SELECT k.id,
                          COALESCE(SUM(u.actual_cost) FILTER (WHERE u.created_at >= b.first_at AND u.created_at < b.now_at),0)::float8 AS total,
                          COALESCE(SUM(u.actual_cost) FILTER (WHERE u.created_at >= b.today_at),0)::float8 AS today
                   FROM public.api_keys k CROSS JOIN bounds b
                   LEFT JOIN public.usage_logs u ON u.api_key_id=k.id AND u.user_id=k.user_id
                        AND u.created_at >= LEAST(b.first_at,b.today_at)
                   WHERE k.user_id=$1 AND k.deleted_at IS NULL AND k.id > 0 AND k.id=ANY($2)
                   GROUP BY k.id"#,
                &[&user_id, &key_ids],
            ).await.map_err(database_error)?;
            let mut stats = serde_json::Map::new();
            for row in rows {
                let id = row.get::<_, i64>("id");
                stats.insert(id.to_string(), json!({
                    "api_key_id": id,
                    "today_actual_cost": row.get::<_, f64>("today"),
                    "total_actual_cost": row.get::<_, f64>("total"),
                }));
            }
            tx.commit().await.map_err(database_error)?;
            Ok(Value::Object(stats))
        }).await.map_err(|_| UsageListError::Timeout)?;
        lease.clean = result.is_ok();
        result
    }

    pub async fn user_usage_overview(&self, user_id: i64) -> Result<Value, UsageListError> {
        if user_id <= 0 {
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
            let data = overview(&tx, user_id).await?;
            tx.commit().await.map_err(database_error)?;
            Ok(data)
        })
        .await
        .map_err(|_| UsageListError::Timeout)?;
        lease.clean = result.is_ok();
        result
    }

    /// Distinguish a missing row from a foreign row using only its owner ID.
    pub async fn user_usage_detail(&self, user_id: i64, id: i64) -> Result<Value, UsageListError> {
        let (_admitted, mut lease) = self.usage_client().await?;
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

async fn check_filter_key(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    api_key_id: Option<i64>,
) -> Result<(), UsageListError> {
    if let Some(id) = api_key_id {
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
            return Err(denied);
        }
    }

    Ok(())
}

// List and stats use the same owner, model, request, and billing predicates.
const REQUESTED_MODEL: &str = "COALESCE(NULLIF(BTRIM(requested_model),''),model)";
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
            OR ($9='token' AND (billing_mode IS NULL OR billing_mode='') AND COALESCE(image_count,0)<=0))";

const LIST_DATES: &str = "AND ($10::text IS NULL OR public.usage_logs.created_at >= \
            (($10::text::date)::timestamp AT TIME ZONE COALESCE( \
                (SELECT name FROM pg_timezone_names WHERE name=$12::text), current_setting('sub2api.server_timezone')))) \
        AND ($11::text IS NULL OR public.usage_logs.created_at < \
            (((($11::text::date)+1)::timestamp) AT TIME ZONE COALESCE( \
                (SELECT name FROM pg_timezone_names WHERE name=$12::text), current_setting('sub2api.server_timezone'))))";

async fn list(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    query: UsagePageQuery,
    statement_timeout: Duration,
    server_timezone: &str,
) -> Result<UsagePage, UsageListError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    configure_usage_transaction(&tx, statement_timeout, server_timezone).await?;
    tx.query_one("SELECT set_config('TimeZone','UTC',true)", &[])
        .await
        .map_err(database_error)?;
    if let Err(error) = check_filter_key(&tx, user_id, query.filters.api_key_id).await {
        tx.commit().await.map_err(database_error)?;
        return Err(error);
    }

    let params = query.filters.params(&user_id);
    let sort_order = match query.sort_order {
        UsageSortOrder::Asc => "ASC",
        UsageSortOrder::Desc => "DESC",
    };
    let sort_value = match query.sort_by {
        UsageSortBy::CreatedAt => "created_at",
        UsageSortBy::Model => REQUESTED_MODEL,
        UsageSortBy::Id => "id",
    };
    let total: i64 = tx
        .query_one(&format!("SELECT COUNT(*) {FILTERS} {LIST_DATES}"), &params)
        .await
        .map_err(database_error)?
        .get(0);
    let byte_limit = MAX_PAGE_BYTES as i64;
    let mut page_params = Vec::from(params);
    page_params.extend_from_slice(&[&query.limit, &query.offset, &byte_limit]);
    let rows = tx
        .query(
            &format!(
                r#"WITH page AS MATERIALIZED (
                    SELECT {USAGE_FIELDS}, {sort_value} AS sort_value
                    {FILTERS} {LIST_DATES} ORDER BY sort_value {sort_order}, id {sort_order} LIMIT $13 OFFSET $14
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
            &page_params,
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

// Go's AddDate normalizes an overflowing day into the following month.
const ANALYTICS_RANGE: &str = r#"WITH zone AS (
    SELECT COALESCE((SELECT name FROM pg_timezone_names WHERE name=$12::text),
                    current_setting('sub2api.server_timezone')) AS tz
), clock AS (
    SELECT tz, transaction_timestamp() AT TIME ZONE tz AS local_now FROM zone
), bounds AS (
    SELECT (CASE WHEN $10::text IS NOT NULL THEN $10::text::date::timestamp
                 WHEN $13::text='today' THEN date_trunc('day',local_now)
                 WHEN $13='week' THEN local_now - interval '7 days'
                 WHEN $13='month' THEN date_trunc('month',local_now) - interval '1 month'
                                       + (local_now - date_trunc('month',local_now))
                 ELSE date_trunc('day',local_now) - interval '7 days' END)
                 AT TIME ZONE tz AS first_at,
           CASE WHEN $11::text IS NOT NULL THEN (($11::text::date+1)::timestamp AT TIME ZONE tz)
                WHEN $14::boolean THEN transaction_timestamp()
                ELSE (date_trunc('day',local_now) + interval '1 day') AT TIME ZONE tz END AS last_at
    FROM clock
)"#;

async fn configure_usage_transaction(
    tx: &deadpool_postgres::Transaction<'_>,
    statement_timeout: Duration,
    server_timezone: &str,
) -> Result<(), UsageListError> {
    tx.query_one(
        "SELECT set_config('statement_timeout',$1,true)",
        &[&format!("{}ms", statement_timeout.as_millis())],
    )
    .await
    .map_err(database_error)?;
    let configured = tx
        .query_opt(
            "SELECT set_config('sub2api.server_timezone',name,true)
         FROM pg_timezone_names WHERE name=$1",
            &[&server_timezone],
        )
        .await
        .map_err(database_error)?;
    if configured.is_none() {
        return Err(StoreError::InvalidTimezone.into());
    }
    Ok(())
}

async fn begin_usage_analytics<'a>(
    client: &'a mut deadpool_postgres::Object,
    user_id: i64,
    api_key_id: Option<i64>,
    statement_timeout: Duration,
    server_timezone: &str,
) -> Result<deadpool_postgres::Transaction<'a>, UsageListError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    configure_usage_transaction(&tx, statement_timeout, server_timezone).await?;
    if let Err(error) = check_filter_key(&tx, user_id, api_key_id).await {
        tx.commit().await.map_err(database_error)?;
        return Err(error);
    }
    Ok(tx)
}

async fn usage_analytics(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    filters: UsageFilters,
    period: &str,
    analytics: UsageAnalytics<'_>,
    statement_timeout: Duration,
    server_timezone: &str,
) -> Result<Value, UsageListError> {
    let tx = begin_usage_analytics(
        client,
        user_id,
        filters.api_key_id,
        statement_timeout,
        server_timezone,
    )
    .await?;
    let has_period = !period.trim().is_empty();
    let mut params = Vec::from(filters.params(&user_id));
    params.extend_from_slice(&[&period, &has_period]);
    let data = match analytics {
        UsageAnalytics::DailyKey(days) => {
            let key = filters.api_key_id.ok_or(UsageListError::ApiKeyNotFound)?;
            daily_key_usage(&tx, user_id, key, filters.timezone.as_deref(), days).await?
        }
        UsageAnalytics::Stats => stats(&tx, &params).await?,
        UsageAnalytics::Trend(granularity) => trend(&tx, &params, granularity).await?,
        UsageAnalytics::Models => models(&tx, &params).await?,
        UsageAnalytics::Snapshot {
            granularity,
            include_trend,
            include_models,
            include_groups,
        } => {
            snapshot(
                &tx,
                &params,
                granularity,
                include_trend,
                include_models,
                include_groups,
            )
            .await?
        }
    };
    if serde_json::to_vec(&data)
        .map_err(|_| UsageListError::DataLimit)?
        .len()
        > MAX_PAGE_BYTES
    {
        return Err(UsageListError::DataLimit);
    }
    tx.commit().await.map_err(database_error)?;
    Ok(data)
}

const ANALYTICS_TOTALS: &str = "COUNT(*) AS requests,
    COALESCE(SUM(input_tokens),0)::bigint AS input_tokens,
    COALESCE(SUM(output_tokens),0)::bigint AS output_tokens,
    COALESCE(SUM(cache_creation_tokens),0)::bigint AS cache_creation_tokens,
    COALESCE(SUM(cache_read_tokens),0)::bigint AS cache_read_tokens,
    COALESCE(SUM(input_tokens::bigint + output_tokens + cache_creation_tokens + cache_read_tokens),0)::bigint AS tokens,
    COALESCE(SUM(total_cost),0)::float8 AS cost,
    COALESCE(SUM(actual_cost),0)::float8 AS actual_cost";

const ANALYTICS_DATE_FILTER: &str = "AND created_at >= (SELECT first_at FROM bounds)
    AND created_at < (SELECT last_at FROM bounds)";

const DASHBOARD_TODAY: &str =
    "date_trunc('day', transaction_timestamp(), current_setting('sub2api.server_timezone'))";

async fn overview(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
) -> Result<Value, UsageListError> {
    let totals = tx.query_one(
        &format!(r#"WITH key_counts AS (
               SELECT count(*) AS total_api_keys, count(*) FILTER (WHERE status='active') AS active_api_keys
               FROM public.api_keys WHERE user_id=$1 AND deleted_at IS NULL
           ), usage_totals AS (
               SELECT {ANALYTICS_TOTALS},
                      COALESCE(AVG(duration_ms),0)::float8 AS average_duration_ms,
                      COUNT(*) FILTER (WHERE today) AS today_requests,
                      COALESCE(SUM(input_tokens) FILTER (WHERE today),0)::bigint AS today_input_tokens,
                      COALESCE(SUM(output_tokens) FILTER (WHERE today),0)::bigint AS today_output_tokens,
                      COALESCE(SUM(cache_creation_tokens) FILTER (WHERE today),0)::bigint AS today_cache_creation_tokens,
                      COALESCE(SUM(cache_read_tokens) FILTER (WHERE today),0)::bigint AS today_cache_read_tokens,
                      COALESCE(SUM(total_cost) FILTER (WHERE today),0)::float8 AS today_cost,
                      COALESCE(SUM(actual_cost) FILTER (WHERE today),0)::float8 AS today_actual_cost,
                      COUNT(*) FILTER (WHERE recent) / 5 AS rpm,
                      COALESCE(SUM(input_tokens::bigint + output_tokens) FILTER (WHERE recent),0)::bigint / 5 AS tpm
               FROM (SELECT input_tokens,output_tokens,cache_creation_tokens,cache_read_tokens,
                            total_cost,actual_cost,duration_ms,
                            created_at >= {DASHBOARD_TODAY} AS today,
                            created_at >= transaction_timestamp() - interval '5 minutes' AS recent
                     FROM public.usage_logs WHERE user_id=$1) AS scoped
           )
           SELECT * FROM key_counts CROSS JOIN usage_totals"#),
        &[&user_id],
    ).await.map_err(database_error)?;
    let today_input: i64 = totals.get("today_input_tokens");
    let today_output: i64 = totals.get("today_output_tokens");
    let today_creation: i64 = totals.get("today_cache_creation_tokens");
    let today_read: i64 = totals.get("today_cache_read_tokens");
    let today_tokens = [today_input, today_output, today_creation, today_read]
        .into_iter()
        .try_fold(0_i64, i64::checked_add)
        .ok_or(UsageListError::DataLimit)?;
    let mut data = json!({
        "total_api_keys": totals.get::<_, i64>("total_api_keys"),
        "active_api_keys": totals.get::<_, i64>("active_api_keys"),
        "total_requests": totals.get::<_, i64>("requests"),
        "total_input_tokens": totals.get::<_, i64>("input_tokens"),
        "total_output_tokens": totals.get::<_, i64>("output_tokens"),
        "total_cache_creation_tokens": totals.get::<_, i64>("cache_creation_tokens"),
        "total_cache_read_tokens": totals.get::<_, i64>("cache_read_tokens"),
        "total_tokens": totals.get::<_, i64>("tokens"),
        "total_cost": totals.get::<_, f64>("cost"),
        "total_actual_cost": totals.get::<_, f64>("actual_cost"),
        "today_requests": totals.get::<_, i64>("today_requests"),
        "today_input_tokens": today_input,
        "today_output_tokens": today_output,
        "today_cache_creation_tokens": today_creation,
        "today_cache_read_tokens": today_read,
        "today_tokens": today_tokens,
        "today_cost": totals.get::<_, f64>("today_cost"),
        "today_actual_cost": totals.get::<_, f64>("today_actual_cost"),
        "average_duration_ms": totals.get::<_, f64>("average_duration_ms"),
        "rpm": totals.get::<_, i64>("rpm"),
        "tpm": totals.get::<_, i64>("tpm"),
    });
    let rows = tx.query(
        &format!(r#"WITH scoped AS (
               SELECT CASE WHEN g.platform='composite' THEN a.platform
                           ELSE COALESCE(NULLIF(g.platform,''),a.platform) END AS platform,
                      u.actual_cost,
                      u.input_tokens::bigint + u.output_tokens + u.cache_creation_tokens + u.cache_read_tokens AS tokens,
                      u.created_at >= {DASHBOARD_TODAY} AS today
               FROM public.usage_logs u
               LEFT JOIN public.groups g ON g.id=u.group_id
               LEFT JOIN public.accounts a ON a.id=u.account_id
               WHERE u.user_id=$1 AND u.actual_cost > 0
           )
           SELECT platform, COUNT(*) AS total_requests, COALESCE(SUM(tokens),0)::bigint AS total_tokens,
                  SUM(actual_cost)::float8 AS total_actual_cost,
                  COUNT(*) FILTER (WHERE today) AS today_requests,
                  COALESCE(SUM(tokens) FILTER (WHERE today),0)::bigint AS today_tokens,
                  COALESCE(SUM(actual_cost) FILTER (WHERE today),0)::float8 AS today_actual_cost
           FROM scoped WHERE platform <> ''
           GROUP BY platform ORDER BY SUM(actual_cost) DESC, platform COLLATE "C" LIMIT 1001"#),
        &[&user_id],
    ).await.map_err(database_error)?;
    if rows.len() > 1000 {
        return Err(UsageListError::DataLimit);
    }
    if !rows.is_empty() {
        let platforms = rows
            .iter()
            .map(|row| {
                json!({
                    "platform": row.get::<_, &str>("platform"),
                    "total_requests": row.get::<_, i64>("total_requests"),
                    "total_tokens": row.get::<_, i64>("total_tokens"),
                    "total_actual_cost": row.get::<_, f64>("total_actual_cost"),
                    "today_requests": row.get::<_, i64>("today_requests"),
                    "today_tokens": row.get::<_, i64>("today_tokens"),
                    "today_actual_cost": row.get::<_, f64>("today_actual_cost"),
                })
            })
            .collect();
        data["by_platform"] = Value::Array(platforms);
    }
    if serde_json::to_vec(&data)
        .map_err(|_| UsageListError::DataLimit)?
        .len()
        > MAX_PAGE_BYTES
    {
        return Err(UsageListError::DataLimit);
    }
    Ok(data)
}

async fn stats(
    tx: &deadpool_postgres::Transaction<'_>,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Value, UsageListError> {
    let rows = tx
        .query(
            &format!(
                r#"{ANALYTICS_RANGE}, scoped AS (
                       SELECT COALESCE(NULLIF(TRIM(inbound_endpoint),''),'unknown') AS endpoint,
                              input_tokens,output_tokens,cache_creation_tokens,cache_read_tokens,
                              total_cost,actual_cost,duration_ms
                       {FILTERS} {ANALYTICS_DATE_FILTER}
                   )
                   SELECT endpoint, {ANALYTICS_TOTALS},
                          COALESCE(SUM(cache_creation_tokens::bigint + cache_read_tokens),0)::bigint AS cache_tokens,
                          COALESCE(AVG(duration_ms),0)::float8 AS average_duration_ms
                   FROM scoped GROUP BY GROUPING SETS ((),(endpoint))
                   ORDER BY endpoint IS NOT NULL, requests DESC, endpoint COLLATE "C"
                   LIMIT 1002"#
            ),
            params,
        )
        .await
        .map_err(database_error)?;
    // The overall totals row is followed by at most 1000 endpoint rows.
    if rows.len() > 1001 {
        return Err(UsageListError::DataLimit);
    }
    let (total, endpoints) = rows.split_first().ok_or(UsageListError::DataLimit)?;
    let mut data = json!({
        "total_requests": total.get::<_, i64>("requests"),
        "total_input_tokens": total.get::<_, i64>("input_tokens"),
        "total_output_tokens": total.get::<_, i64>("output_tokens"),
        "total_cache_creation_tokens": total.get::<_, i64>("cache_creation_tokens"),
        "total_cache_read_tokens": total.get::<_, i64>("cache_read_tokens"),
        "total_cache_tokens": total.get::<_, i64>("cache_tokens"),
        "total_tokens": total.get::<_, i64>("tokens"),
        "total_cost": total.get::<_, f64>("cost"),
        "total_actual_cost": total.get::<_, f64>("actual_cost"),
        "average_duration_ms": total.get::<_, f64>("average_duration_ms"),
    });
    if !endpoints.is_empty() {
        let endpoints = endpoints
            .iter()
            .map(|row| {
                json!({
                    "endpoint": row.get::<_, &str>("endpoint"),
                    "requests": row.get::<_, i64>("requests"),
                    "total_tokens": row.get::<_, i64>("tokens"),
                    "cost": row.get::<_, f64>("cost"),
                    "actual_cost": row.get::<_, f64>("actual_cost"),
                })
            })
            .collect();
        data["endpoints"] = Value::Array(endpoints);
    }
    Ok(data)
}

const ANALYTICS_LABELS: &str = "to_char(first_at AT TIME ZONE tz,'YYYY-MM-DD') AS start_date,
    to_char((last_at - interval '24 hours') AT TIME ZONE tz,'YYYY-MM-DD') AS end_date";

pub const MAX_DAILY_KEY_DAYS: i32 = 90;

async fn daily_key_usage(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    key_id: i64,
    timezone: Option<&str>,
    days: i32,
) -> Result<Value, UsageListError> {
    if !(1..=MAX_DAILY_KEY_DAYS).contains(&days) {
        return Err(UsageListError::DataLimit);
    }
    let rows = tx.query(
        &format!(r#"WITH zone AS (
                       SELECT COALESCE((SELECT name FROM pg_timezone_names WHERE name=$3::text), current_setting('sub2api.server_timezone')) AS tz
                   ), clock AS (
                       SELECT (transaction_timestamp() AT TIME ZONE tz)::date AS today,tz FROM zone
                   ), bounds AS (
                       SELECT today-($4::int-1) AS first_day,today,tz FROM clock
                   ), points AS (
                       SELECT to_char(created_at AT TIME ZONE current_setting('sub2api.server_timezone'),'YYYY-MM-DD') AS date,
                              {ANALYTICS_TOTALS}
                       FROM public.usage_logs CROSS JOIN bounds
                       WHERE user_id=$1 AND api_key_id=$2
                         AND created_at >= (first_day::timestamp AT TIME ZONE tz)
                         AND created_at < ((today+1)::timestamp AT TIME ZONE tz)
                       GROUP BY date ORDER BY date LIMIT 1000
                   )
                   SELECT first_day::text AS start_date,today::text AS end_date,points.*
                   FROM bounds LEFT JOIN points ON true ORDER BY points.date"#),
        &[&user_id, &key_id, &timezone, &days],
    ).await.map_err(database_error)?;
    let first = rows.first().ok_or(UsageListError::DataLimit)?;
    let items: Vec<_> = rows
        .iter()
        .filter_map(|row| {
            let date = row.get::<_, Option<&str>>("date")?;
            let mut point = project_analytics_totals(row);
            let fields = point
                .as_object_mut()
                .expect("analytics totals are an object");
            let writes = fields
                .remove("cache_creation_tokens")
                .expect("analytics totals include cache creation tokens");
            fields.insert("cache_write_tokens".into(), writes);
            fields.insert("date".into(), json!(date));
            Some(point)
        })
        .collect();
    Ok(json!({"items":items,"days":days,
        "start_date":first.get::<_, &str>("start_date"),"end_date":first.get::<_, &str>("end_date")}))
}

async fn trend(
    tx: &deadpool_postgres::Transaction<'_>,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    granularity: &str,
) -> Result<Value, UsageListError> {
    let date_format = match granularity {
        "hour" => "YYYY-MM-DD HH24:00",
        "week" => "IYYY-IW",
        "month" => "YYYY-MM",
        _ => "YYYY-MM-DD",
    };
    let mut trend_params = params.to_vec();
    trend_params.push(&date_format);
    let rows = tx
        .query(
            &format!(
                r#"{ANALYTICS_RANGE}, points AS (
                       SELECT to_char(created_at AT TIME ZONE current_setting('sub2api.server_timezone'),$15) AS date,
                              {ANALYTICS_TOTALS}
                       {FILTERS} {ANALYTICS_DATE_FILTER}
                       GROUP BY date ORDER BY date LIMIT 1001
                   )
                   SELECT {ANALYTICS_LABELS}, points.*
                   FROM bounds CROSS JOIN zone LEFT JOIN points ON true
                   ORDER BY points.date"#
            ),
            &trend_params,
        )
        .await
        .map_err(database_error)?;
    if rows.len() > 1000 {
        return Err(UsageListError::DataLimit);
    }
    let first = rows.first().ok_or(UsageListError::DataLimit)?;
    let mut points = Vec::with_capacity(rows.len());
    for row in &rows {
        if let Some(date) = row.get::<_, Option<&str>>("date") {
            let mut data = project_analytics_totals(row);
            data["date"] = json!(date);
            points.push(data);
        }
    }
    Ok(json!({
        "start_date": first.get::<_, &str>("start_date"),
        "end_date": first.get::<_, &str>("end_date"),
        "granularity": granularity,
        "trend": points,
    }))
}

async fn models(
    tx: &deadpool_postgres::Transaction<'_>,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Value, UsageListError> {
    let rows = tx.query(
        &format!(r#"{ANALYTICS_RANGE}, grouped AS (
                       SELECT {REQUESTED_MODEL} AS model, {ANALYTICS_TOTALS}
                       {FILTERS} {ANALYTICS_DATE_FILTER}
                       GROUP BY {REQUESTED_MODEL} ORDER BY tokens DESC, {REQUESTED_MODEL} COLLATE "C"
                       LIMIT 1001
                   )
                   SELECT {ANALYTICS_LABELS}, grouped.*
                   FROM bounds CROSS JOIN zone LEFT JOIN grouped ON true
                   ORDER BY grouped.tokens DESC, grouped.model COLLATE "C""#),
        params,
    ).await.map_err(database_error)?;
    if rows.len() > 1000 {
        return Err(UsageListError::DataLimit);
    }
    let first = rows.first().ok_or(UsageListError::DataLimit)?;
    let mut models = Vec::with_capacity(rows.len());
    for row in &rows {
        if let Some(model) = row.get::<_, Option<&str>>("model") {
            let mut data = project_analytics_totals(row);
            data["model"] = json!(model);
            models.push(data);
        }
    }
    Ok(json!({
        "start_date": first.get::<_, &str>("start_date"),
        "end_date": first.get::<_, &str>("end_date"),
        "models": models,
    }))
}

async fn snapshot(
    tx: &deadpool_postgres::Transaction<'_>,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    granularity: &str,
    include_trend: bool,
    include_models: bool,
    include_groups: bool,
) -> Result<Value, UsageListError> {
    use tokio_postgres::types::Type;

    // This query uses only the range parameters ($10 through $14).
    let metadata_params = params[9..]
        .iter()
        .copied()
        .zip([Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL])
        .collect::<Vec<_>>();
    let range = ANALYTICS_RANGE
        .replace("$10", "$1")
        .replace("$11", "$2")
        .replace("$12", "$3")
        .replace("$13", "$4")
        .replace("$14", "$5");
    let metadata = tx.query_typed_one(
        &format!(r#"{range}
                   SELECT {ANALYTICS_LABELS},
                          to_char(transaction_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS generated_at
                   FROM bounds CROSS JOIN zone"#),
        &metadata_params,
    ).await.map_err(database_error)?;
    let mut data = json!({
        "generated_at": metadata.get::<_, &str>("generated_at"),
        "start_date": metadata.get::<_, &str>("start_date"),
        "end_date": metadata.get::<_, &str>("end_date"),
        "granularity": granularity,
    });
    if include_trend {
        let mut series = trend(tx, params, granularity).await?;
        data["trend"] = series["trend"].take();
    }
    if include_models {
        let mut series = models(tx, params).await?;
        data["models"] = series["models"].take();
    }
    if include_groups {
        data["groups"] = groups(tx, params).await?;
    }
    Ok(data)
}

async fn groups(
    tx: &deadpool_postgres::Transaction<'_>,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Value, UsageListError> {
    let rows = tx.query(
        &format!(r#"{ANALYTICS_RANGE}, grouped AS (
                       SELECT group_id, {ANALYTICS_TOTALS}
                       {FILTERS} {ANALYTICS_DATE_FILTER}
                       GROUP BY group_id ORDER BY tokens DESC, group_id NULLS FIRST LIMIT 1001
                   )
                   SELECT COALESCE(grouped.group_id,0) AS group_id, COALESCE(g.name,'') AS group_name,
                          grouped.requests, grouped.tokens, grouped.cost, grouped.actual_cost
                   FROM grouped LEFT JOIN public.groups g ON g.id=grouped.group_id
                   ORDER BY grouped.tokens DESC, grouped.group_id NULLS FIRST"#),
        params,
    ).await.map_err(database_error)?;
    if rows.len() > 1000 {
        return Err(UsageListError::DataLimit);
    }
    Ok(Value::Array(
        rows.iter()
            .map(|row| {
                json!({
                    "group_id": row.get::<_, i64>("group_id"),
                    "group_name": row.get::<_, &str>("group_name"),
                    "requests": row.get::<_, i64>("requests"),
                    "total_tokens": row.get::<_, i64>("tokens"),
                    "cost": row.get::<_, f64>("cost"),
                    "actual_cost": row.get::<_, f64>("actual_cost"),
                })
            })
            .collect(),
    ))
}

fn project_analytics_totals(row: &tokio_postgres::Row) -> Value {
    json!({
        "requests": row.get::<_, i64>("requests"),
        "input_tokens": row.get::<_, i64>("input_tokens"),
        "output_tokens": row.get::<_, i64>("output_tokens"),
        "cache_creation_tokens": row.get::<_, i64>("cache_creation_tokens"),
        "cache_read_tokens": row.get::<_, i64>("cache_read_tokens"),
        "total_tokens": row.get::<_, i64>("tokens"),
        "cost": row.get::<_, f64>("cost"),
        "actual_cost": row.get::<_, f64>("actual_cost"),
    })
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
