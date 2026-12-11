//! Owner-scoped, bounded usage-log pagination.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use serde_json::{Value, json};
use std::time::Duration;
use tokio_postgres::IsolationLevel;

pub const MAX_PAGE_SIZE: i64 = 1000;
const MAX_PAGE_BYTES: usize = 1024 * 1024;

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

#[derive(Debug)]
pub struct UsagePage {
    pub items: Vec<Value>,
    pub total: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum UsageListError {
    #[error("api key not found")]
    ApiKeyNotFound,
    #[error("the selected API key belongs to another user")]
    ForeignApiKey,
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
        "SELECT set_config('statement_timeout',$1,true)",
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
    let order_by = match query.sort_by {
        UsageSortBy::CreatedAt => {
            format!("public.usage_logs.created_at {sort_order},public.usage_logs.id {sort_order}")
        }
        UsageSortBy::Model => format!(
            "COALESCE(NULLIF(BTRIM(requested_model),''),model) {sort_order},public.usage_logs.id {sort_order}"
        ),
        UsageSortBy::Id => format!("public.usage_logs.id {sort_order}"),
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
                r#"SELECT id,user_id,api_key_id,account_id,request_id,
                    COALESCE(NULLIF(BTRIM(requested_model),''),model) AS model,
                    group_id,subscription_id,input_tokens,output_tokens,cache_creation_tokens,
                    cache_read_tokens,input_cost::float8,output_cost::float8,cache_creation_cost::float8,
                    cache_read_cost::float8,total_cost::float8,actual_cost::float8,rate_multiplier::float8,
                    billing_type,stream,duration_ms,
                    RTRIM(RTRIM(to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US'),'0'),'.') || 'Z' AS created_at
                    {FILTERS} ORDER BY {order_by} LIMIT $13 OFFSET $14"#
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
            ],
        )
        .await
        .map_err(database_error)?;
    let mut items = Vec::with_capacity(rows.len());
    let mut bytes = 0usize;
    for row in rows {
        let item = json!({
            "id": row.get::<_, i64>(0),
            "user_id": row.get::<_, i64>(1),
            "api_key_id": row.get::<_, i64>(2),
            "account_id": row.get::<_, i64>(3),
            "request_id": row.get::<_, Option<String>>(4),
            "model": row.get::<_, String>(5),
            "group_id": row.get::<_, Option<i64>>(6),
            "subscription_id": row.get::<_, Option<i64>>(7),
            "input_tokens": row.get::<_, i32>(8),
            "output_tokens": row.get::<_, i32>(9),
            "cache_creation_tokens": row.get::<_, i32>(10),
            "cache_read_tokens": row.get::<_, i32>(11),
            "input_cost": row.get::<_, f64>(12),
            "output_cost": row.get::<_, f64>(13),
            "cache_creation_cost": row.get::<_, f64>(14),
            "cache_read_cost": row.get::<_, f64>(15),
            "total_cost": row.get::<_, f64>(16),
            "actual_cost": row.get::<_, f64>(17),
            "rate_multiplier": row.get::<_, f64>(18),
            "billing_type": row.get::<_, i16>(19),
            "stream": row.get::<_, bool>(20),
            "duration_ms": row.get::<_, Option<i32>>(21),
            "created_at": row.get::<_, String>(22),
        });
        bytes = bytes.saturating_add(
            serde_json::to_vec(&item)
                .map_err(|_| UsageListError::DataLimit)?
                .len(),
        );
        if bytes > MAX_PAGE_BYTES {
            return Err(UsageListError::DataLimit);
        }
        items.push(item);
    }
    tx.commit().await.map_err(database_error)?;
    Ok(UsagePage { items, total })
}
