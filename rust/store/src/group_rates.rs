//! User-scoped rate overrides, distinct from RPM overrides and billing writes.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use std::{collections::BTreeMap, time::Duration};

const MAX_GROUP_RATES: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum GroupRateError {
    #[error("too many user group rates")]
    DataLimit,
    #[error("invalid user group rate")]
    InvalidData,
    #[error("user group rates read timed out")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    pub async fn user_group_rates(
        &self,
        user_id: i64,
    ) -> Result<BTreeMap<i64, f64>, GroupRateError> {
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
            read_rates(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| GroupRateError::Timeout)??;
        lease.clean = true;
        Ok(result)
    }
}

async fn read_rates(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    statement_timeout: Duration,
) -> Result<BTreeMap<i64, f64>, GroupRateError> {
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    tx.batch_execute(&format!(
        "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
        statement_timeout.as_millis()
    ))
    .await
    .map_err(database_error)?;
    let sentinel = i64::try_from(MAX_GROUP_RATES + 1).expect("constant fits i64");
    let rows = tx.query(
        "SELECT group_id, rate_multiplier::double precision FROM public.user_group_rate_multipliers WHERE user_id=$1 AND rate_multiplier IS NOT NULL ORDER BY group_id LIMIT $2",
        &[&user_id, &sentinel],
    ).await.map_err(database_error)?;
    if rows.len() > MAX_GROUP_RATES {
        return Err(GroupRateError::DataLimit);
    }
    let mut rates = BTreeMap::new();
    for row in rows {
        let group: i64 = row.try_get(0).map_err(database_error)?;
        let rate: f64 = row.try_get(1).map_err(database_error)?;
        if !rate.is_finite() {
            return Err(GroupRateError::InvalidData);
        }
        rates.insert(group, rate);
    }
    tx.commit().await.map_err(database_error)?;
    Ok(rates)
}
