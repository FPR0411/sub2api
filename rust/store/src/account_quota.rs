//! Port of usage_billing_repo.go:473-643 and account_repo.go:4021-4108.
//! Only the two fixed bound parameters are runtime input. SQL fragments are
//! compiled once, never derived from account metadata or request strings.
use crate::{AccountQuotaState, StoreError, database_error};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const NOW_UTC: &str = r#"to_char(NOW() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#;
const NEXT_DAILY: &str = r#"(CASE WHEN COALESCE(extra->>'quota_daily_reset_mode','rolling')='fixed' THEN to_char((CASE WHEN NOW()>=(date_trunc('day',NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))+(COALESCE((extra->>'quota_daily_reset_hour')::int,0)||' hours')::interval) AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC') THEN (date_trunc('day',NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))+(COALESCE((extra->>'quota_daily_reset_hour')::int,0)||' hours')::interval+'1 day'::interval) AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC') ELSE (date_trunc('day',NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))+(COALESCE((extra->>'quota_daily_reset_hour')::int,0)||' hours')::interval) AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC') END) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') ELSE NULL END)"#;
const NEXT_WEEKLY: &str = r#"(CASE WHEN COALESCE(extra->>'quota_weekly_reset_mode','rolling')='fixed' THEN to_char((CASE WHEN ((COALESCE((extra->>'quota_weekly_reset_day')::int,1)-EXTRACT(DOW FROM NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))::int+7)%7)=0 AND NOW()>=(date_trunc('day',NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))+(COALESCE((extra->>'quota_weekly_reset_hour')::int,0)||' hours')::interval) AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC') THEN (date_trunc('day',NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))+(COALESCE((extra->>'quota_weekly_reset_hour')::int,0)||' hours')::interval+'7 days'::interval) AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC') ELSE (date_trunc('day',NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))+(COALESCE((extra->>'quota_weekly_reset_hour')::int,0)||' hours')::interval+(((COALESCE((extra->>'quota_weekly_reset_day')::int,1)-EXTRACT(DOW FROM NOW() AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC'))::int+7)%7)||' days')::interval) AT TIME ZONE COALESCE(extra->>'quota_reset_timezone','UTC') END) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') ELSE NULL END)"#;

fn sql(index: usize) -> String {
    let mut set="COALESCE(extra,'{}'::jsonb)||jsonb_build_object('quota_used',COALESCE((extra->>'quota_used')::numeric,0)+$1::text::numeric)".to_owned();
    let mut predicate = "id=$2 AND deleted_at IS NULL".to_owned();
    if index != 3 {
        predicate.push_str(" AND jsonb_typeof(extra)='object'");
    }
    for (i, period, hours, next) in [
        (1, "daily", 24, NEXT_DAILY),
        (2, "weekly", 168, NEXT_WEEKLY),
    ] {
        if index & i != 0 {
            let expired = format!(
                "(CASE WHEN COALESCE(extra->>'quota_{period}_reset_mode','rolling')='fixed' THEN NOW()>=COALESCE((extra->>'quota_{period}_reset_at')::timestamptz,'1970-01-01'::timestamptz) ELSE COALESCE((extra->>'quota_{period}_start')::timestamptz,'1970-01-01'::timestamptz)+'{hours} hours'::interval<=NOW() END)"
            );
            set.push_str(&format!("||CASE WHEN COALESCE((extra->>'quota_{period}_limit')::numeric,0)>0 THEN jsonb_build_object('quota_{period}_used',CASE WHEN {expired} THEN $1::text::numeric ELSE COALESCE((extra->>'quota_{period}_used')::numeric,0)+$1::text::numeric END,'quota_{period}_start',CASE WHEN {expired} THEN {NOW_UTC} ELSE COALESCE(extra->>'quota_{period}_start',{NOW_UTC}) END)||CASE WHEN {expired} AND {next} IS NOT NULL THEN jsonb_build_object('quota_{period}_reset_at',{next}) ELSE '{{}}'::jsonb END ELSE '{{}}'::jsonb END"));
        } else {
            // Type-safe guards are essential. String/boolean limits force the
            // full SQL, where malformed numeric text fails instead of bypassing.
            predicate.push_str(&format!(" AND (extra->'quota_{period}_limit' IS NULL OR jsonb_typeof(extra->'quota_{period}_limit')='null' OR (jsonb_typeof(extra->'quota_{period}_limit')='number' AND extra->'quota_{period}_limit'<='0'::jsonb))"));
        }
    }
    format!(
        "UPDATE accounts SET extra=({set}),updated_at=NOW() WHERE {predicate} RETURNING COALESCE((extra->>'quota_used')::numeric,0)::text,COALESCE((extra->>'quota_limit')::numeric,0)::text,COALESCE((extra->>'quota_daily_used')::numeric,0)::text,COALESCE((extra->>'quota_daily_limit')::numeric,0)::text,COALESCE((extra->>'quota_weekly_used')::numeric,0)::text,COALESCE((extra->>'quota_weekly_limit')::numeric,0)::text"
    )
}
fn queries() -> &'static [String; 4] {
    static QUERIES: OnceLock<[String; 4]> = OnceLock::new();
    QUERIES.get_or_init(|| std::array::from_fn(sql))
}
fn float(text: &str) -> Result<f64, StoreError> {
    let n = text
        .parse::<f64>()
        .map_err(|_| StoreError::Database("22003".into()))?;
    if !n.is_finite() {
        return Err(StoreError::Database("22003".into()));
    }
    Ok(n)
}
fn crossed(used: &str, limit: &str, amount: f64) -> Result<bool, StoreError> {
    // Preserve upstream's float64 threshold test; do not round the stored JSON
    // numeric values or the returned state. Monetary writes stay exact NUMERIC.
    let used = float(used)?;
    let limit = float(limit)?;
    Ok(limit > 0.0 && used >= limit && (used - amount) < limit)
}
pub(crate) async fn increment(
    tx: &deadpool_postgres::Transaction<'_>,
    id: i64,
    amount: &str,
    daily: bool,
    weekly: bool,
) -> Result<Option<AccountQuotaState>, StoreError> {
    let index = usize::from(daily) | (usize::from(weekly) << 1);
    let mut row = tx
        .query_opt(&queries()[index], &[&amount, &id])
        .await
        .map_err(database_error)?;
    if row.is_none() && index != 3 {
        row = tx
            .query_opt(&queries()[3], &[&amount, &id])
            .await
            .map_err(database_error)?;
    }
    let Some(row) = row else { return Ok(None) };
    let state = AccountQuotaState {
        total_used: row.try_get(0).map_err(database_error)?,
        total_limit: row.try_get(1).map_err(database_error)?,
        daily_used: row.try_get(2).map_err(database_error)?,
        daily_limit: row.try_get(3).map_err(database_error)?,
        weekly_used: row.try_get(4).map_err(database_error)?,
        weekly_limit: row.try_get(5).map_err(database_error)?,
    };
    let amount = float(amount)?;
    // Go scans all six fields before testing any dimension. Do not let an
    // earlier crossing hide overflow/invalid state in a later field.
    let crossed_total = crossed(&state.total_used, &state.total_limit, amount)?;
    let crossed_daily = crossed(&state.daily_used, &state.daily_limit, amount)?;
    let crossed_weekly = crossed(&state.weekly_used, &state.weekly_limit, amount)?;
    if crossed_total || crossed_daily || crossed_weekly {
        let material = format!("account_changed\0{id}\0\0");
        let key = format!("scheduler_outbox:{:x}", Sha256::digest(material.as_bytes()));
        tx.execute("INSERT INTO scheduler_outbox(event_type,account_id,group_id,payload,dedup_key) VALUES('account_changed',$1,NULL,NULL,$2) ON CONFLICT(dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING",&[&id,&key]).await.map_err(database_error)?;
    }
    Ok(Some(state))
}
