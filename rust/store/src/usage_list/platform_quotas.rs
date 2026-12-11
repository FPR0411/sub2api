use super::{UsageListError, begin_usage_analytics};
use crate::{LocalStore, database_error};
use serde_json::Value;

const MAX_QUOTAS: i64 = 1_000;

impl LocalStore {
    pub async fn user_platform_quotas(&self, user_id: i64) -> Result<Value, UsageListError> {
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
            tx.query_one(
                "SELECT set_config('TimeZone', current_setting('sub2api.server_timezone'), true)",
                &[],
            )
            .await
            .map_err(database_error)?;
            let row = tx
                .query_one(QUOTA_VIEW, &[&user_id, &(MAX_QUOTAS + 1)])
                .await
                .map_err(database_error)?;
            let json = row
                .try_get::<_, Option<&str>>(0)
                .map_err(database_error)?
                .ok_or(UsageListError::DataLimit)?;
            let quotas = serde_json::from_str(json).map_err(|_| UsageListError::DataLimit)?;
            tx.commit().await.map_err(database_error)?;
            Ok(quotas)
        })
        .await
        .map_err(|_| UsageListError::Timeout)?;
        lease.clean = result.is_ok();
        result
    }
}

// Daily and weekly boundaries are calendar arithmetic in the configured zone.
// A monthly window lasts exactly 720 hours across offset changes.
const QUOTA_VIEW: &str = r#"
WITH bounds AS (
    SELECT date_trunc('day', local_now) AT TIME ZONE zone AS day_start,
           (date_trunc('day', local_now) + interval '1 day') AT TIME ZONE zone AS next_day,
           date_trunc('week', local_now) AT TIME ZONE zone AS week_start,
           (date_trunc('week', local_now) + interval '7 days') AT TIME ZONE zone AS next_week,
           transaction_timestamp() - interval '720 hours' AS month_cutoff
    FROM (SELECT localtimestamp AS local_now, current_setting('TimeZone') AS zone) clock
), scoped AS (
    SELECT id, platform, daily_limit_usd, weekly_limit_usd, monthly_limit_usd,
           daily_usage_usd, weekly_usage_usd, monthly_usage_usd,
           daily_window_start, weekly_window_start, monthly_window_start
    FROM public.user_platform_quotas
    WHERE user_id = $1 AND deleted_at IS NULL
    ORDER BY id LIMIT $2
), projected AS (
    SELECT id, platform,
           daily_limit_usd::float8 AS daily_limit_usd,
           CASE WHEN daily_window_start < day_start THEN 0 ELSE daily_usage_usd END::float8 AS daily_usage_usd,
           CASE WHEN daily_window_start >= day_start THEN next_day END AS daily_reset,
           weekly_limit_usd::float8 AS weekly_limit_usd,
           CASE WHEN weekly_window_start < week_start THEN 0 ELSE weekly_usage_usd END::float8 AS weekly_usage_usd,
           CASE WHEN weekly_window_start >= week_start THEN next_week END AS weekly_reset,
           monthly_limit_usd::float8 AS monthly_limit_usd,
           CASE WHEN monthly_window_start <= month_cutoff THEN 0 ELSE monthly_usage_usd END::float8 AS monthly_usage_usd,
           CASE WHEN monthly_window_start > month_cutoff THEN monthly_window_start + interval '720 hours' END AS monthly_reset
    FROM scoped CROSS JOIN bounds
)
SELECT CASE WHEN count(*) < $2 THEN COALESCE(json_agg(json_build_object(
    'platform', platform,
    'daily_limit_usd', daily_limit_usd,
    'daily_usage_usd', daily_usage_usd,
    'daily_window_resets_at', replace(to_char(daily_reset, 'YYYY-MM-DD"T"HH24:MI:SSTZH:TZM'), '+00:00', 'Z'),
    'weekly_limit_usd', weekly_limit_usd,
    'weekly_usage_usd', weekly_usage_usd,
    'weekly_window_resets_at', replace(to_char(weekly_reset, 'YYYY-MM-DD"T"HH24:MI:SSTZH:TZM'), '+00:00', 'Z'),
    'monthly_limit_usd', monthly_limit_usd,
    'monthly_usage_usd', monthly_usage_usd,
    'monthly_window_resets_at', replace(to_char(monthly_reset, 'YYYY-MM-DD"T"HH24:MI:SSTZH:TZM'), '+00:00', 'Z')
) ORDER BY id)::text, '[]') END
FROM projected
"#;
