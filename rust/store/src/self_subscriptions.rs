//! Bounded, read-only subscription snapshot for the authenticated user's panel.
use crate::{
    LocalStore, QuarantinedClient, StoreError, available_groups::GROUP_FIELDS, database_error,
};
use std::time::SystemTime;

const MAX_SUBSCRIPTIONS: i64 = 1024;
const MAX_PROJECTION_BYTES: i64 = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum SubscriptionReadError {
    #[error("subscription list exceeds resource limit")]
    DataLimit,
    #[error("subscription list read timed out")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Only the user DTO fields are selected. Window metadata is separate so that
/// progress can use the persisted values while the list normalizes stale usage.
pub struct SubscriptionRow {
    pub subscription_json: String,
    pub group_json: Option<String>,
    pub as_of: SystemTime,
    pub expires_at: SystemTime,
    pub one_time_daily: bool,
    pub resets_at: [Option<SystemTime>; 3],
}

impl LocalStore {
    pub async fn self_subscriptions(
        &self,
        user_id: i64,
        active_only: bool,
    ) -> Result<Vec<SubscriptionRow>, SubscriptionReadError> {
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
        let rows = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = lease
                .object
                .as_mut()
                .expect("owned until drop")
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(database_error)?;
            tx.batch_execute(&format!(
                "SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};",
                self.limits.statement_timeout.as_millis()
            ))
            .await
            .map_err(database_error)?;
            let rows = tx
                .query(
                    &subscription_query(),
                    &[
                        &user_id,
                        &active_only,
                        &(MAX_SUBSCRIPTIONS + 1),
                        &MAX_PROJECTION_BYTES,
                        &self.server_timezone(),
                    ],
                )
                .await
                .map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            Ok::<_, StoreError>(rows)
        })
        .await
        .map_err(|_| SubscriptionReadError::Timeout)??;
        lease.clean = true;
        drop(lease);
        rows.into_iter()
            .map(|row| {
                Ok(SubscriptionRow {
                    subscription_json: row
                        .try_get::<_, Option<String>>("subscription_json")
                        .map_err(database_error)?
                        .ok_or(SubscriptionReadError::DataLimit)?,
                    group_json: row.try_get("group_json").map_err(database_error)?,
                    as_of: row.try_get("as_of").map_err(database_error)?,
                    expires_at: row.try_get("expires_at").map_err(database_error)?,
                    one_time_daily: row.try_get("one_time_daily").map_err(database_error)?,
                    resets_at: [
                        row.try_get("daily_reset").map_err(database_error)?,
                        row.try_get("weekly_reset").map_err(database_error)?,
                        row.try_get("monthly_reset").map_err(database_error)?,
                    ],
                })
            })
            .collect()
    }
}

// One statement, including the optional public group. Never send a truncated
// list or a partially loaded group to the application. Daily boundaries are
// calendar dates in the configured zone, weekly/monthly periods are elapsed
// hours. The legacy initial midnight anchor is corrected only on the start day.
fn subscription_query() -> String {
    format!(
        r#"WITH selected AS MATERIALIZED (
            SELECT id,user_id,group_id,starts_at,expires_at,status,
                   daily_window_start,weekly_window_start,monthly_window_start,
                   daily_usage_usd::float8,weekly_usage_usd::float8,monthly_usage_usd::float8,
                   created_at,updated_at
              FROM public.user_subscriptions
             WHERE user_id=$1 AND deleted_at IS NULL
               AND (NOT $2::boolean OR (status='active' AND expires_at>statement_timestamp()))
             ORDER BY created_at DESC,id DESC LIMIT $3
        ), projected AS MATERIALIZED (
            SELECT s.id,s.created_at,s.expires_at,s.starts_at,s.daily_window_start,
                   s.weekly_window_start,s.monthly_window_start,
                   to_jsonb(s)::text AS sub_json,g.payload,
                   g.id IS NOT NULL AND g.payload IS NULL AS oversized,
                   date_trunc('day',s.starts_at,$5::text) AS initial_midnight,
                   s.expires_at <= (((s.starts_at AT TIME ZONE $5::text) + interval '1 day')
                                    AT TIME ZONE $5::text) AS one_time_daily
              FROM selected s
              LEFT JOIN LATERAL (
                  SELECT id, CASE WHEN octet_length(description)::bigint
                                      + COALESCE(octet_length(i18n::text),0)
                                      + COALESCE(octet_length(video_model_prices::text),0)
                                      + COALESCE(octet_length(reasoning_effort_mappings::text),0) <= 65536
                                  THEN to_jsonb(group_data)::text END AS payload
                    FROM (SELECT {GROUP_FIELDS} FROM public.groups g
                           WHERE g.id=s.group_id AND g.deleted_at IS NULL) group_data
              ) g ON true
        ), sized AS (
            SELECT count(*) < $3 AND NOT bool_or(oversized)
                   AND sum(octet_length(sub_json) + COALESCE(octet_length(payload),0)) <= $4::bigint AS fits
              FROM projected
        )
        SELECT CASE WHEN fits THEN sub_json END AS subscription_json,
               CASE WHEN fits THEN payload END AS group_json,
               statement_timestamp() AS as_of,expires_at,one_time_daily,
               CASE WHEN daily_window_start IS NULL THEN NULL
                    WHEN one_time_daily THEN expires_at
                    ELSE (date_trunc('day',daily_window_start AT TIME ZONE $5::text) + interval '1 day')
                         AT TIME ZONE $5::text END AS daily_reset,
               (CASE WHEN weekly_window_start=initial_midnight THEN starts_at ELSE weekly_window_start END)
                   + interval '168 hours' AS weekly_reset,
               (CASE WHEN monthly_window_start=initial_midnight THEN starts_at ELSE monthly_window_start END)
                   + interval '720 hours' AS monthly_reset
          FROM projected CROSS JOIN sized ORDER BY created_at DESC,id DESC"#
    )
}
