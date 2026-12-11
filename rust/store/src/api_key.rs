//! Bounded API-key authentication reads. Internal records, never public serialization.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use std::{
    fmt,
    time::{Duration, SystemTime},
};
use tokio_postgres::{IsolationLevel, Row};

/// Go's `service.MaxAPIKeyCredentialBytes` bound for an incoming credential.
pub const MAX_API_KEY_CREDENTIAL_BYTES: usize = 1024;
pub const MAX_API_KEY_FIELD_BYTES: usize = 16 * 1024;
pub const MAX_API_KEY_IP_JSON_BYTES: usize = 16 * 1024;
pub const MAX_API_KEY_TOTAL_BYTES: usize = 64 * 1024;

#[derive(Clone, Eq, PartialEq)]
pub struct ApiKeyGroup {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub platform: String,
    pub subscription_type: String,
    pub rate_multiplier: Option<String>,
    pub rpm_limit: Option<i32>,
}

/// One authenticated key joined with its live user and (if present) live group.
#[derive(Clone, Eq, PartialEq)]
pub struct ApiKeyAuth {
    pub key_id: i64,
    pub user_id: i64,
    pub group_id: Option<i64>,
    pub status: String,
    pub expires_at: Option<SystemTime>,
    pub quota: Option<String>,
    pub quota_used: String,
    pub rate_limit_5h: Option<String>,
    pub rate_limit_1d: Option<String>,
    pub rate_limit_7d: Option<String>,
    pub usage_5h: String,
    pub usage_1d: String,
    pub usage_7d: String,
    pub window_5h_start: Option<SystemTime>,
    pub window_1d_start: Option<SystemTime>,
    pub window_7d_start: Option<SystemTime>,
    pub ip_whitelist_json: Option<String>,
    pub ip_blacklist_json: Option<String>,
    pub user_status: String,
    pub user_role: String,
    pub user_balance: String,
    pub user_concurrency: i32,
    pub group: Option<ApiKeyGroup>,
}

macro_rules! redacted_debug {
    ($type:ty, $name:literal) => {
        impl fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!($name, "([REDACTED])"))
            }
        }
    };
}
redacted_debug!(ApiKeyAuth, "ApiKeyAuth");
redacted_debug!(ApiKeyGroup, "ApiKeyGroup");

#[derive(Debug, thiserror::Error)]
pub enum ApiKeyError {
    /// No live key, or its user is gone; indistinguishable to an unauthenticated caller.
    #[error("api key not found")]
    Missing,
    #[error("api key credential is not a bounded text value")]
    InvalidInput,
    #[error("api key record exceeds resource limit")]
    DataLimit,
    #[error("api key read timed out")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    /// Exact-equality lookup, matching the unique index. The credential is never
    /// trimmed or case-folded, and it is never echoed by any error value.
    pub async fn api_key_auth(&self, credential: &str) -> Result<ApiKeyAuth, ApiKeyError> {
        if credential.is_empty() || credential.len() > MAX_API_KEY_CREDENTIAL_BYTES {
            return Err(ApiKeyError::InvalidInput);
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
            api_key_transaction(
                lease.object.as_mut().expect("owned until drop"),
                credential,
                self.limits.statement_timeout,
            ),
        )
        .await;
        match result {
            Ok(Ok(found)) => {
                lease.clean = true;
                found.ok_or(ApiKeyError::Missing)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(ApiKeyError::Timeout),
        }
    }
}

fn read_error(error: tokio_postgres::Error) -> ApiKeyError {
    ApiKeyError::Store(database_error(error))
}

async fn api_key_transaction(
    client: &mut deadpool_postgres::Object,
    credential: &str,
    statement_timeout: Duration,
) -> Result<Option<ApiKeyAuth>, ApiKeyError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(read_error)?;
    tx.batch_execute(&format!(
        "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
        statement_timeout.as_millis(),
    ))
    .await
    .map_err(read_error)?;
    // The key's user must be live; a soft-deleted user cannot authenticate.
    let matches = tx
        .query(
            "SELECT k.id FROM public.api_keys k
             JOIN public.users u ON u.id=k.user_id AND u.deleted_at IS NULL
             WHERE k.key=$1 AND k.deleted_at IS NULL ORDER BY k.id LIMIT 2",
            &[&credential],
        )
        .await
        .map_err(read_error)?;
    let key_id: i64 = match matches.as_slice() {
        [] => {
            // A normal miss has no work to retain; finish the read before reusing its connection.
            tx.rollback().await.map_err(read_error)?;
            return Ok(None);
        }
        [row] => row.try_get(0).map_err(read_error)?,
        _ => return Err(ApiKeyError::DataLimit),
    };
    let bound = i64::try_from(MAX_API_KEY_FIELD_BYTES).expect("constant fits i64");
    let bounded: bool = tx
        .query_one(
            "SELECT octet_length(k.name)<=$2::bigint AND octet_length(k.status)<=$2::bigint
              AND octet_length(k.quota_used::text)<=$2::bigint
              AND COALESCE(octet_length(k.quota::text),0)<=$2::bigint
              AND COALESCE(octet_length(k.rate_limit_5h::text),0)<=$2::bigint
              AND COALESCE(octet_length(k.rate_limit_1d::text),0)<=$2::bigint
              AND COALESCE(octet_length(k.rate_limit_7d::text),0)<=$2::bigint
              AND octet_length(k.usage_5h::text)<=$2::bigint AND octet_length(k.usage_1d::text)<=$2::bigint
              AND octet_length(k.usage_7d::text)<=$2::bigint
              AND COALESCE(octet_length(k.ip_whitelist::text),0)<=$3::bigint
              AND COALESCE(octet_length(k.ip_blacklist::text),0)<=$3::bigint
              AND octet_length(u.status)<=$2::bigint AND octet_length(u.role)<=$2::bigint
              AND octet_length(u.balance::text)<=$2::bigint
              AND COALESCE(octet_length(g.name),0)<=$2::bigint
              AND COALESCE(octet_length(g.status),0)<=$2::bigint
              AND COALESCE(octet_length(g.platform),0)<=$2::bigint
              AND COALESCE(octet_length(g.subscription_type),0)<=$2::bigint
              AND COALESCE(octet_length(g.rate_multiplier::text),0)<=$2::bigint
             FROM public.api_keys k
             JOIN public.users u ON u.id=k.user_id
             LEFT JOIN public.groups g ON g.id=k.group_id AND g.deleted_at IS NULL
             WHERE k.id=$1 AND k.deleted_at IS NULL AND u.deleted_at IS NULL",
            &[
                &key_id,
                &bound,
                &i64::try_from(MAX_API_KEY_IP_JSON_BYTES).expect("constant fits i64"),
            ],
        )
        .await
        .map_err(read_error)?
        .try_get(0)
        .map_err(read_error)?;
    if !bounded {
        return Err(ApiKeyError::DataLimit);
    }
    let row = tx
        .query_one(
            "SELECT k.id,k.user_id,k.group_id,k.status,k.expires_at,k.quota::text,
              k.quota_used::text,k.rate_limit_5h::text,k.rate_limit_1d::text,
              k.rate_limit_7d::text,k.usage_5h::text,k.usage_1d::text,k.usage_7d::text,
              k.window_5h_start,k.window_1d_start,k.window_7d_start,
              k.ip_whitelist::text AS ip_whitelist_json,
              k.ip_blacklist::text AS ip_blacklist_json,
              u.status AS user_status,u.role AS user_role,u.balance::text AS user_balance,
              u.concurrency AS user_concurrency,
              g.id AS group_ident,g.name AS group_name,g.status AS group_status,
              g.platform AS group_platform,g.subscription_type AS group_subscription_type,
              g.rate_multiplier::text AS group_rate_multiplier,g.rpm_limit AS group_rpm_limit
             FROM public.api_keys k
             JOIN public.users u ON u.id=k.user_id
             LEFT JOIN public.groups g ON g.id=k.group_id AND g.deleted_at IS NULL
             WHERE k.id=$1 AND k.deleted_at IS NULL AND u.deleted_at IS NULL",
            &[&key_id],
        )
        .await
        .map_err(read_error)?;
    let found = decode(&row)?;
    tx.commit().await.map_err(read_error)?;
    Ok(Some(found))
}

fn decode(row: &Row) -> Result<ApiKeyAuth, ApiKeyError> {
    let group_ident: Option<i64> = row.try_get("group_ident").map_err(read_error)?;
    let group = match group_ident {
        None => None,
        Some(id) => Some(ApiKeyGroup {
            id,
            name: row.try_get("group_name").map_err(read_error)?,
            status: row.try_get("group_status").map_err(read_error)?,
            platform: row.try_get("group_platform").map_err(read_error)?,
            subscription_type: row.try_get("group_subscription_type").map_err(read_error)?,
            rate_multiplier: row.try_get("group_rate_multiplier").map_err(read_error)?,
            rpm_limit: row.try_get("group_rpm_limit").map_err(read_error)?,
        }),
    };
    Ok(ApiKeyAuth {
        key_id: row.try_get("id").map_err(read_error)?,
        user_id: row.try_get("user_id").map_err(read_error)?,
        group_id: row.try_get("group_id").map_err(read_error)?,
        status: row.try_get("status").map_err(read_error)?,
        expires_at: row.try_get("expires_at").map_err(read_error)?,
        quota: row.try_get("quota").map_err(read_error)?,
        quota_used: row.try_get("quota_used").map_err(read_error)?,
        rate_limit_5h: row.try_get("rate_limit_5h").map_err(read_error)?,
        rate_limit_1d: row.try_get("rate_limit_1d").map_err(read_error)?,
        rate_limit_7d: row.try_get("rate_limit_7d").map_err(read_error)?,
        usage_5h: row.try_get("usage_5h").map_err(read_error)?,
        usage_1d: row.try_get("usage_1d").map_err(read_error)?,
        usage_7d: row.try_get("usage_7d").map_err(read_error)?,
        window_5h_start: row.try_get("window_5h_start").map_err(read_error)?,
        window_1d_start: row.try_get("window_1d_start").map_err(read_error)?,
        window_7d_start: row.try_get("window_7d_start").map_err(read_error)?,
        ip_whitelist_json: row.try_get("ip_whitelist_json").map_err(read_error)?,
        ip_blacklist_json: row.try_get("ip_blacklist_json").map_err(read_error)?,
        user_status: row.try_get("user_status").map_err(read_error)?,
        user_role: row.try_get("user_role").map_err(read_error)?,
        user_balance: row.try_get("user_balance").map_err(read_error)?,
        user_concurrency: row.try_get("user_concurrency").map_err(read_error)?,
        group,
    })
}
