//! Read-only view of groups the authenticated user can bind.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use std::time::Duration;
use tokio_postgres::IsolationLevel;

const MAX_GROUPS: usize = 1024;
const MAX_PROJECTION_BYTES: i64 = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AvailableGroupError {
    #[error("group list exceeds resource limit")]
    DataLimit,
    #[error("group list read timed out")]
    Timeout,
    #[error("user not found")]
    MissingUser,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    /// The result contains public fields and the i18n source for the HTTP
    /// projection, not a dump of the stored group row.
    pub async fn available_groups(&self, user_id: i64) -> Result<Vec<String>, AvailableGroupError> {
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
            read_groups(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| AvailableGroupError::Timeout)??;
        lease.clean = true;
        Ok(result)
    }
}

async fn read_groups(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    timeout: Duration,
) -> Result<Vec<String>, AvailableGroupError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", timeout.as_millis())).await.map_err(database_error)?;
    let restricted: bool = tx
        .query_opt(
            "SELECT restrict_public_groups FROM public.users WHERE id=$1 AND deleted_at IS NULL",
            &[&user_id],
        )
        .await
        .map_err(database_error)?
        .ok_or(AvailableGroupError::MissingUser)?
        .try_get(0)
        .map_err(database_error)?;
    let sentinel = i64::try_from(MAX_GROUPS + 1).expect("constant fits i64");
    let query = format!(
        r#"WITH selected AS (
            SELECT g.sort_order, {GROUP_FIELDS}
            FROM public.groups g
            WHERE g.status='active' AND g.deleted_at IS NULL AND CASE
              WHEN g.subscription_type='subscription' THEN EXISTS (
                SELECT 1 FROM public.user_subscriptions s WHERE s.user_id=$1 AND s.group_id=g.id
                  AND s.status='active' AND s.deleted_at IS NULL AND s.expires_at>statement_timestamp())
              ELSE (NOT $2 AND NOT g.is_exclusive) OR EXISTS (
                SELECT 1 FROM public.user_allowed_groups a WHERE a.user_id=$1 AND a.group_id=g.id)
            END
            ORDER BY g.sort_order, g.id LIMIT $3
        ), projected AS MATERIALIZED (
            SELECT sort_order, id,
                   CASE WHEN octet_length(description)::bigint
                           + COALESCE(octet_length(i18n::text), 0)
                           + COALESCE(octet_length(video_model_prices::text), 0)
                           + COALESCE(octet_length(reasoning_effort_mappings::text), 0) <= 65536
                        THEN (to_jsonb(selected)-'sort_order')::text END AS data FROM selected
        )
        SELECT CASE WHEN count(data) OVER () = count(*) OVER () AND count(*) OVER () < $3 AND sum(octet_length(data)) OVER () <= $4
               THEN data END FROM projected ORDER BY sort_order, id"#
    );
    let rows = tx
        .query(
            &query,
            &[&user_id, &restricted, &sentinel, &MAX_PROJECTION_BYTES],
        )
        .await
        .map_err(database_error)?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        groups.push(
            row.try_get::<_, Option<String>>(0)
                .map_err(database_error)?
                .ok_or(AvailableGroupError::DataLimit)?,
        );
    }
    tx.commit().await.map_err(database_error)?;
    Ok(groups)
}

pub(crate) const GROUP_FIELDS: &str = r#"g.id, g.name, COALESCE(g.description,'') AS description,
              g.platform, g.rate_multiplier::float8 AS rate_multiplier, g.is_exclusive,
              g.status, g.subscription_type, g.i18n, g.daily_limit_usd::float8 AS daily_limit_usd,
              g.weekly_limit_usd::float8 AS weekly_limit_usd, g.monthly_limit_usd::float8 AS monthly_limit_usd,
              g.long_context_pricing_enabled, g.allow_image_generation, g.allow_batch_image_generation,
              g.image_count_billing, g.image_rate_independent, g.image_rate_multiplier::float8 AS image_rate_multiplier,
              g.batch_image_discount_multiplier::float8 AS batch_image_discount_multiplier,
              g.batch_image_hold_multiplier::float8 AS batch_image_hold_multiplier, g.video_rate_independent,
              g.video_rate_multiplier::float8 AS video_rate_multiplier, g.peak_rate_enabled, g.peak_start, g.peak_end,
              g.peak_rate_multiplier::float8 AS peak_rate_multiplier, g.image_price_1k::float8 AS image_price_1k,
              g.image_price_2k::float8 AS image_price_2k, g.image_price_4k::float8 AS image_price_4k,
              g.video_price_480p::float8 AS video_price_480p, g.video_price_720p::float8 AS video_price_720p,
              g.video_price_1080p::float8 AS video_price_1080p, g.video_model_prices,
              g.web_search_price_per_call::float8 AS web_search_price_per_call, g.search_price_per_1k::float8 AS search_price_per_1k,
              g.audio_realtime_price_per_min::float8 AS audio_realtime_price_per_min,
              g.audio_tts_price_per_million_chars::float8 AS audio_tts_price_per_million_chars,
              g.audio_stt_price_per_hour::float8 AS audio_stt_price_per_hour,
              g.claude_code_only, g.fallback_group_id, g.fallback_group_id_on_invalid_request,
              g.allow_messages_dispatch, g.allow_live, g.require_oauth_only, g.require_privacy_set, g.rpm_limit,
              g.max_reasoning_effort, g.max_reasoning_effort_over_limit, g.reasoning_effort_mappings,
              g.created_at, g.updated_at"#;
