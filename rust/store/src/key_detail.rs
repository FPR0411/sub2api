//! Read a user's own API key panel data, never used for relay authentication.
use crate::{
    LocalStore, QuarantinedClient, StoreError, available_groups::GROUP_FIELDS, database_error,
};
use std::time::Duration;
use tokio_postgres::IsolationLevel;

#[derive(Debug, thiserror::Error)]
pub enum KeyDetailError {
    #[error("API key not found")]
    Missing,
    #[error("API key projection exceeded its data limit")]
    DataLimit,
    #[error("API key read timed out")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub struct KeyDetail {
    pub json: String,
    pub group_json: Option<String>,
}

impl LocalStore {
    pub async fn owned_key_detail(&self, owner: i64, id: i64) -> Result<KeyDetail, KeyDetailError> {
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
            read_key(
                lease.object.as_mut().expect("owned until drop"),
                owner,
                id,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| KeyDetailError::Timeout)??;
        lease.clean = true;
        result.ok_or(KeyDetailError::Missing)
    }
}

async fn read_key(
    client: &mut deadpool_postgres::Object,
    owner: i64,
    id: i64,
    timeout: Duration,
) -> Result<Option<KeyDetail>, KeyDetailError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", timeout.as_millis())).await.map_err(database_error)?;
    let query = format!(
        r#"
        SELECT data.group_id,
               CASE WHEN COALESCE(octet_length(data.ip_whitelist::text),0)::bigint
                       + COALESCE(octet_length(data.ip_blacklist::text),0) <= 65536
                    THEN to_jsonb(data)::text END
        FROM (
            SELECT {KEY_FIELDS}
            FROM public.api_keys WHERE user_id=$1 AND id=$2 AND deleted_at IS NULL
        ) AS data"#
    );
    let Some(row) = tx
        .query_opt(&query, &[&owner, &id])
        .await
        .map_err(database_error)?
    else {
        tx.commit().await.map_err(database_error)?;
        return Ok(None);
    };
    let group_id: Option<i64> = row.try_get(0).map_err(database_error)?;
    let json = row
        .try_get::<_, Option<String>>(1)
        .map_err(database_error)?
        .ok_or(KeyDetailError::DataLimit)?;
    let group_json = if let Some(group_id) = group_id {
        let query = format!(
            r#"
            SELECT CASE WHEN octet_length(description)::bigint + COALESCE(octet_length(i18n::text),0)
                         + COALESCE(octet_length(video_model_prices::text),0)
                         + COALESCE(octet_length(reasoning_effort_mappings::text),0) <= 65536
                        THEN to_jsonb(data)::text END
            FROM (SELECT {GROUP_FIELDS} FROM public.groups g WHERE g.id=$1 AND g.deleted_at IS NULL) AS data"#
        );
        tx.query_opt(&query, &[&group_id])
            .await
            .map_err(database_error)?
            .map(|row| {
                row.try_get::<_, Option<String>>(0)
                    .map_err(database_error)?
                    .ok_or(KeyDetailError::DataLimit)
            })
            .transpose()?
    } else {
        None
    };
    tx.commit().await.map_err(database_error)?;
    Ok(Some(KeyDetail { json, group_json }))
}

pub(crate) const KEY_FIELDS: &str = r#"id, user_id, key, name, group_id, status, ip_whitelist, ip_blacklist,
                   last_used_at, NULL::text AS last_used_ip, quota::float8, quota_used::float8,
                   expires_at, created_at, updated_at, 0 AS current_concurrency,
                   rate_limit_5h::float8, rate_limit_1d::float8, rate_limit_7d::float8,
                   window_5h_start, window_1d_start, window_7d_start,
                   CASE WHEN window_5h_start + INTERVAL '5 hours' > statement_timestamp() THEN usage_5h::float8 ELSE 0 END AS usage_5h,
                   CASE WHEN window_1d_start + INTERVAL '24 hours' > statement_timestamp() THEN usage_1d::float8 ELSE 0 END AS usage_1d,
                   CASE WHEN window_7d_start + INTERVAL '168 hours' > statement_timestamp() THEN usage_7d::float8 ELSE 0 END AS usage_7d,
                   CASE WHEN window_5h_start + INTERVAL '5 hours' > statement_timestamp() THEN window_5h_start + INTERVAL '5 hours' END AS reset_5h_at,
                   CASE WHEN window_1d_start + INTERVAL '24 hours' > statement_timestamp() THEN window_1d_start + INTERVAL '24 hours' END AS reset_1d_at,
                   CASE WHEN window_7d_start + INTERVAL '168 hours' > statement_timestamp() THEN window_7d_start + INTERVAL '168 hours' END AS reset_7d_at"#;
