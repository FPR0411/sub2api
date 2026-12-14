//! Experimental generated-key creation. User-row locks serialize checks and
//! inserts across Rust writers with the same PostgreSQL database.
use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error,
    key_detail::{KEY_FIELDS, KeyDetail},
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct CustomFailures(Mutex<HashMap<i64, (u8, Instant)>>);

impl CustomFailures {
    // Go's Redis pipeline renews the full TTL on every collision. Only
    // retain owner IDs, counts and deadlines. The owner row serializes writes.
    const TTL: Duration = Duration::from_secs(24 * 60 * 60);
    const CAPACITY: usize = 16_384;
    fn allowed(&self, owner: i64, now: Instant) -> bool {
        let mut entries = self.0.lock().expect("custom key failures");
        if let Some(&(count, until)) = entries.get(&owner) {
            return now >= until || count < 20;
        }
        if entries.len() >= Self::CAPACITY {
            entries.retain(|_, (_, until)| now < *until);
        }
        entries.len() < Self::CAPACITY
    }
    fn record(&self, owner: i64, now: Instant) {
        let mut entries = self.0.lock().expect("custom key failures");
        if entries.len() >= Self::CAPACITY && !entries.contains_key(&owner) {
            return;
        }
        let (count, until) = entries.entry(owner).or_insert((0, now));
        *count = if now >= *until {
            1
        } else {
            count.saturating_add(1)
        };
        *until = now + Self::TTL;
    }
}

#[test]
fn custom_conflicts_expire_one_day_after_last_conflict_per_user() {
    let failures = CustomFailures::default();
    let start = Instant::now();
    for _ in 0..19 {
        failures.record(7, start);
    }
    let later = start + Duration::from_secs(1800);
    assert!(failures.allowed(7, later));
    failures.record(7, later);
    assert!(failures.allowed(8, later));
    assert!(!failures.allowed(7, later + Duration::from_secs(86399)));
    assert!(failures.allowed(7, later + Duration::from_secs(86400)));
}

pub struct GeneratedKey<'a> {
    pub credential: &'a str,
    pub escaped_name: &'a str,
    pub group_id: Option<i64>,
    pub quota: f64,
    pub expires_in_days: Option<i32>,
    pub ip_whitelist: Option<&'a [String]>,
    pub ip_blacklist: Option<&'a [String]>,
    pub rate_limits: [Option<f64>; 3],
}

#[derive(Debug, thiserror::Error)]
pub enum KeyCreateError {
    #[error("custom key unavailable")]
    Unavailable,
    #[error("custom key collision limit reached")]
    CollisionLimit,
    #[error("invalid key request")]
    Invalid,
    #[error("user not found")]
    MissingUser,
    #[error("group not found")]
    MissingGroup,
    #[error("group is not available to the user")]
    GroupDenied,
    #[error("subscription binding is not supported in the experimental build")]
    UnsupportedGroup,
    #[error("active key limit reached")]
    ActiveLimit,
    #[error("rolling hourly key limit reached")]
    HourlyLimit,
    #[error("API key creation outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    pub async fn create_generated_key(
        &self,
        owner_id: i64,
        key: GeneratedKey<'_>,
    ) -> Result<KeyDetail, KeyCreateError> {
        if !key.credential.strip_prefix("sk-").is_some_and(|digits| {
            digits.len() == 64
                && digits
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }) {
            return Err(KeyCreateError::Invalid);
        }
        self.insert_key(owner_id, key, None).await
    }

    pub async fn create_custom_key(
        &self,
        owner_id: i64,
        key: GeneratedKey<'_>,
    ) -> Result<KeyDetail, KeyCreateError> {
        self.insert_key(owner_id, key, Some(&self.custom_failures))
            .await
    }

    async fn insert_key(
        &self,
        owner_id: i64,
        key: GeneratedKey<'_>,
        failures: Option<&CustomFailures>,
    ) -> Result<KeyDetail, KeyCreateError> {
        if key.escaped_name.is_empty()
            || key.escaped_name.chars().count() > 100
            || key.escaped_name.contains('\0')
            || !key.quota.is_finite()
            || !(0.0..1_000_000_000_000.0).contains(&key.quota)
            || key
                .expires_in_days
                .is_some_and(|days| !(1..=36500).contains(&days))
            || key
                .rate_limits
                .into_iter()
                .flatten()
                .any(|rate| !rate.is_finite() || rate < 0.0)
        {
            return Err(KeyCreateError::Invalid);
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
            create(
                lease.object.as_mut().expect("owned until drop"),
                owner_id,
                key,
                failures,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| KeyCreateError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(result)
    }
}

async fn create(
    client: &mut deadpool_postgres::Object,
    owner_id: i64,
    key: GeneratedKey<'_>,
    failures: Option<&CustomFailures>,
    timeout: Duration,
) -> Result<KeyDetail, KeyCreateError> {
    let whitelist_json = key
        .ip_whitelist
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| KeyCreateError::Invalid)?;
    let blacklist_json = key
        .ip_blacklist
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| KeyCreateError::Invalid)?;
    let tx = client.transaction().await.map_err(database_error)?;
    tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", timeout.as_millis())).await.map_err(database_error)?;
    let owner = tx.query_opt("SELECT role, restrict_public_groups FROM public.users WHERE id=$1 AND deleted_at IS NULL AND status='active' FOR NO KEY UPDATE", &[&owner_id]).await.map_err(database_error)?.ok_or(KeyCreateError::MissingUser)?;
    let role: String = owner.try_get(0).map_err(database_error)?;
    let restricted: bool = owner.try_get(1).map_err(database_error)?;
    if let Some(group_id) = key.group_id {
        use crate::key_group::KeyGroupError;
        crate::key_group::authorize(&tx, owner_id, group_id, restricted)
            .await
            .map_err(|e| match e {
                KeyGroupError::Missing => KeyCreateError::MissingGroup,
                KeyGroupError::Denied => KeyCreateError::GroupDenied,
                KeyGroupError::Unsupported => KeyCreateError::UnsupportedGroup,
                KeyGroupError::Store(error) => KeyCreateError::Store(error),
            })?;
    }
    if let Some(failures) = failures {
        if !failures.allowed(owner_id, Instant::now()) {
            return Err(KeyCreateError::CollisionLimit);
        }
        if !(16..=128).contains(&key.credential.len())
            || !key
                .credential
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(KeyCreateError::Unavailable);
        }
        // Keep Go's error precedence when the owner has reached a creation cap.
        if tx
            .query_opt(
                "SELECT 1 FROM public.api_keys WHERE key=$1",
                &[&key.credential],
            )
            .await
            .map_err(database_error)?
            .is_some()
        {
            failures.record(owner_id, Instant::now());
            return Err(KeyCreateError::Unavailable);
        }
    }
    // Count soft-deleted keys in the recent limit, so revocation never refunds it.
    let limits = tx.query_one(r#"SELECT
        EXISTS(SELECT 1 FROM public.api_keys WHERE user_id=$1 AND deleted_at IS NULL OFFSET 199 LIMIT 1),
        EXISTS(SELECT 1 FROM public.api_keys WHERE user_id=$1 AND created_at>statement_timestamp()-INTERVAL '1 hour' OFFSET 59 LIMIT 1)"#,
        &[&owner_id]).await.map_err(database_error)?;
    if limits.try_get::<_, bool>(0).map_err(database_error)? {
        return Err(KeyCreateError::ActiveLimit);
    }
    if limits.try_get::<_, bool>(1).map_err(database_error)? {
        return Err(KeyCreateError::HourlyLimit);
    }
    let query = format!(
        r#"WITH inserted AS (
        INSERT INTO public.api_keys(user_id,key,name,group_id,status,quota,expires_at,created_at,updated_at,ip_whitelist,ip_blacklist,rate_limit_5h,rate_limit_1d,rate_limit_7d)
        VALUES($1,$2,$3,$4,'active',$5::float8::numeric,
               statement_timestamp()+make_interval(days => $6::int),statement_timestamp(),statement_timestamp(),$7::text::jsonb,$8::text::jsonb,
               COALESCE($9::float8::numeric,0),COALESCE($10::float8::numeric,0),COALESCE($11::float8::numeric,0))
        ON CONFLICT (key) DO NOTHING RETURNING *
    ) SELECT id,to_jsonb(data)::text FROM (SELECT {KEY_FIELDS} FROM inserted) data"#
    );
    let row = tx
        .query_opt(
            &query,
            &[
                &owner_id,
                &key.credential,
                &key.escaped_name,
                &key.group_id,
                &key.quota,
                &key.expires_in_days,
                &whitelist_json,
                &blacklist_json,
                &key.rate_limits[0],
                &key.rate_limits[1],
                &key.rate_limits[2],
            ],
        )
        .await
        .map_err(database_error)?;
    let Some(row) = row else {
        // Another owner may win between the lookup and insert. Count the
        // conflict before releasing the owner row lock.
        if let Some(failures) = failures {
            failures.record(owner_id, Instant::now());
            return Err(KeyCreateError::Unavailable);
        }
        return Err(StoreError::Unavailable.into());
    };
    let id: i64 = row.try_get(0).map_err(database_error)?;
    let json: String = row.try_get(1).map_err(database_error)?;
    tx.execute(r#"INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code,extra)
        VALUES($1,$2,'jwt','keys.create','POST','/api/v1/keys',200,jsonb_build_object('params',jsonb_build_object('id',$3::bigint::text)))"#,
        &[&owner_id,&role,&id]).await.map_err(database_error)?;
    tx.query_one(
        "SELECT public.enqueue_auth_cache_invalidation($1)",
        &[&key.credential],
    )
    .await
    .map_err(database_error)?;
    tx.commit()
        .await
        .map_err(|_| KeyCreateError::OutcomeUnknown)?;
    Ok(KeyDetail {
        json,
        group_json: None,
    })
}
