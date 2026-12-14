//! Read-only, user-scoped channel catalog. No account/statistics or feature config.
use crate::{
    LocalStore, QuarantinedClient, StoreError, available_groups::GROUP_FIELDS, database_error,
};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_ROWS: i64 = 4096;
const MAX_BYTES: i64 = 2 * 1024 * 1024;

pub enum CatalogView {
    Available(i64),
    Plaza(Option<i64>),
}

/// Internal inputs only. The HTTP projections must not serialize these records.
pub struct CatalogChannel {
    pub name: String,
    pub description: String,
    pub mapping: Value,
    pub groups: Vec<String>,
    pub prices: Vec<Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("channel catalog exceeds resource limit")]
    DataLimit,
    #[error("channel catalog read timed out")]
    Timeout,
    #[error("invalid channel data")]
    Invalid,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    pub async fn self_channels(
        &self,
        view: CatalogView,
    ) -> Result<Vec<CatalogChannel>, CatalogError> {
        let (uid, plaza) = match view {
            CatalogView::Available(id) => (Some(id), false),
            CatalogView::Plaza(uid) => (uid, true),
        };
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
            let tx = lease.object.as_mut().expect("owned until drop").build_transaction()
                .read_only(true).start().await.map_err(database_error)?;
            tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", self.limits.statement_timeout.as_millis())).await.map_err(database_error)?;
            let rows = tx.query(&catalog_query(), &[&uid,&plaza,&(MAX_ROWS+1),&MAX_BYTES]).await.map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            Ok::<_, StoreError>(rows)
        }).await.map_err(|_| CatalogError::Timeout)??;
        lease.clean = true;
        drop(lease);
        assemble(rows)
    }
}

fn assemble(rows: Vec<tokio_postgres::Row>) -> Result<Vec<CatalogChannel>, CatalogError> {
    let mut channels = BTreeMap::<i64, CatalogChannel>::new();
    let mut by_price = BTreeMap::<i64, (i64, usize)>::new();
    for row in rows {
        let raw: String = row
            .try_get::<_, Option<String>>("payload")
            .map_err(database_error)?
            .ok_or(CatalogError::DataLimit)?;
        let owner: i64 = row.try_get("owner_id").map_err(database_error)?;
        let id: i64 = row.try_get("id").map_err(database_error)?;
        let parse = || serde_json::from_str::<Value>(&raw).map_err(|_| CatalogError::Invalid);
        match row.try_get::<_, i32>("kind").map_err(database_error)? {
            0 => {
                let mut header = parse()?;
                channels.insert(
                    id,
                    CatalogChannel {
                        name: header["name"]
                            .as_str()
                            .ok_or(CatalogError::Invalid)?
                            .to_owned(),
                        description: header["description"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned(),
                        mapping: header["model_mapping"].take(),
                        groups: Vec::new(),
                        prices: Vec::new(),
                    },
                );
            }
            1 => channels
                .get_mut(&owner)
                .ok_or(CatalogError::Invalid)?
                .groups
                .push(raw),
            2 => {
                let ch = channels.get_mut(&owner).ok_or(CatalogError::Invalid)?;
                by_price.insert(id, (owner, ch.prices.len()));
                ch.prices.push(parse()?);
            }
            3 => {
                let (channel, index) = *by_price.get(&owner).ok_or(CatalogError::Invalid)?;
                let price = &mut channels
                    .get_mut(&channel)
                    .ok_or(CatalogError::Invalid)?
                    .prices[index];
                price["intervals"]
                    .as_array_mut()
                    .ok_or(CatalogError::Invalid)?
                    .push(parse()?);
            }
            _ => return Err(CatalogError::Invalid),
        }
    }
    Ok(channels.into_values().collect())
}

// Filter inside one snapshot. Plaza is a showcase (public subscription groups
// included); available channels follow bindability, not showcase visibility.
// Return flat, bounded rows rather than duplicating model data for every group.
fn catalog_query() -> String {
    format!(
        r#"WITH visible AS MATERIALIZED (
        SELECT cg.channel_id,g.id AS group_id
        FROM public.channel_groups cg JOIN public.channels c ON c.id=cg.channel_id AND c.status='active'
        JOIN public.groups g ON g.id=cg.group_id AND g.status='active' AND g.deleted_at IS NULL
        LEFT JOIN public.users u ON u.id=$1::bigint AND u.deleted_at IS NULL AND u.status='active'
        CROSS JOIN LATERAL (SELECT
            NOT g.is_exclusive AND NOT COALESCE(u.restrict_public_groups,false) AS public_group,
            EXISTS(SELECT 1 FROM public.user_allowed_groups a WHERE a.user_id=u.id AND a.group_id=g.id) AS allowed,
            EXISTS(SELECT 1 FROM public.user_subscriptions s WHERE s.user_id=u.id AND s.group_id=g.id
                   AND s.status='active' AND s.deleted_at IS NULL AND s.expires_at>statement_timestamp()) AS subscribed
        ) access_flags
        WHERE ($1 IS NULL OR u.id IS NOT NULL) AND CASE
            WHEN $2::boolean THEN public_group OR allowed OR subscribed
            WHEN g.subscription_type='subscription' THEN subscribed
            ELSE public_group OR allowed END
        LIMIT $3
    ), headers AS (
        SELECT c.id,c.name,c.description,c.model_mapping FROM public.channels c
        WHERE c.id IN (SELECT channel_id FROM visible)
    ), group_data AS (
        SELECT v.channel_id,{GROUP_FIELDS},CASE WHEN $2 THEN g.model_pricing END AS model_pricing,
               CASE WHEN $2 THEN r.rate_multiplier::float8 END AS user_rate_multiplier
        FROM visible v JOIN public.groups g ON g.id=v.group_id
        LEFT JOIN public.user_group_rate_multipliers r ON r.group_id=g.id AND r.user_id=$1
    ), prices AS MATERIALIZED (
        SELECT p.id,p.channel_id,p.platform,p.models,p.billing_mode,p.input_price,p.output_price,
               p.cache_write_price,p.cache_write_1h_price,p.cache_write_12h_price,p.cache_read_price,
               p.reasoning_effort_multipliers,p.image_input_price,p.image_output_price,p.per_request_price,
               CASE WHEN $2 THEN p.time_pricing END AS time_pricing,'[]'::jsonb AS intervals
        FROM public.channel_model_pricing p WHERE p.channel_id IN (SELECT channel_id FROM visible) LIMIT $3
    ), intervals AS (
        SELECT i.id,i.pricing_id,i.sort_order,i.min_tokens,i.max_tokens,i.tier_label,
               i.input_price,i.output_price,i.cache_write_price,i.cache_write_1h_price,i.cache_write_12h_price,
               i.cache_read_price,i.input_multiplier,i.output_multiplier,i.cache_write_multiplier,
               i.cache_read_multiplier,i.per_request_price
        FROM public.channel_pricing_intervals i WHERE i.pricing_id IN (SELECT id FROM prices) LIMIT $3
    ), parts AS (
        SELECT 0 AS kind,id AS owner_id,id,0 AS ordinal,CASE WHEN COALESCE(octet_length(description),0)::bigint
            + COALESCE(octet_length(model_mapping::text),0) <= 262144 THEN (to_jsonb(h)-'id')::text END AS data FROM headers h
        UNION ALL
        SELECT 1,channel_id,id,0,CASE WHEN octet_length(description)::bigint + COALESCE(octet_length(i18n::text),0)
            + COALESCE(octet_length(model_pricing::text),0) + COALESCE(octet_length(video_model_prices::text),0)
            + COALESCE(octet_length(reasoning_effort_mappings::text),0) <= 65536 THEN (to_jsonb(g)-'channel_id')::text END FROM group_data g
        UNION ALL
        SELECT 2,channel_id,id,0,CASE WHEN octet_length(models::text)::bigint
            + COALESCE(octet_length(reasoning_effort_multipliers::text),0) + COALESCE(octet_length(time_pricing::text),0) <= 65536
            THEN (to_jsonb(p)-'id'-'channel_id')::text END FROM prices p
        UNION ALL
        SELECT 3,pricing_id,id,sort_order,(to_jsonb(i)-'id'-'pricing_id'-'sort_order')::text FROM intervals i
    ), bounded AS MATERIALIZED (SELECT * FROM parts LIMIT $3)
    SELECT kind,owner_id,id,CASE WHEN count(*) OVER () < $3 AND count(data) OVER () = count(*) OVER ()
           AND sum(octet_length(data)) OVER () <= $4::bigint THEN data END AS payload
    FROM bounded ORDER BY kind,owner_id,ordinal,id"#
    )
}
