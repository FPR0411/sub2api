//! Bounded PostgreSQL settings repository; no public serialization of secrets.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error, identity::Identity};
use std::{collections::BTreeMap, fmt, time::SystemTime};

/// Persistence resource caps, not application setting defaults. UTF-8 bytes are
/// counted without trimming or normalization. Limits can be lowered; hard maxima
/// are 100 key bytes, 4 MiB/value, 16,384 rows and 16 MiB aggregate per direction.
#[derive(Clone, Copy, Debug)]
pub struct SettingsLimits {
    pub key_bytes: usize,
    pub value_bytes: usize,
    pub query_rows: usize,
    pub input_bytes: usize,
    pub output_bytes: usize,
}
impl Default for SettingsLimits {
    fn default() -> Self {
        Self {
            key_bytes: 100,
            value_bytes: 1_048_576,
            query_rows: 4096,
            input_bytes: 4_194_304,
            output_bytes: 4_194_304,
        }
    }
}
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("setting not found")]
    NotFound,
    #[error("invalid settings resource limits")]
    InvalidLimits,
    #[error("setting key must not be empty")]
    EmptyKey,
    #[error("setting text contains a NUL byte")]
    InvalidText,
    #[error("setting key exceeds byte limit")]
    KeyTooLarge,
    #[error("setting value exceeds byte limit")]
    ValueTooLarge,
    #[error("settings input row limit exceeded")]
    TooManyInputs,
    #[error("settings input aggregate byte limit exceeded")]
    InputTooLarge,
    #[error("settings query row limit exceeded")]
    TooManyRows,
    #[error("settings output aggregate byte limit exceeded")]
    OutputTooLarge,
    #[error("settings batch contains duplicate keys")]
    DuplicateKey,
    #[error("administrator authorization changed before mutation")]
    AuthorizationChanged,
    #[error("settings operation timed out; write outcome may be unknown")]
    OutcomeUnknown,
    #[error("settings commit outcome unknown")]
    CommitOutcomeUnknown,
    #[error(transparent)]
    Store(#[from] StoreError),
}
/// Raw internal value. Deliberately has no Display or serialization support.
/// Explicitly exposing a borrowed value transfers secret-handling responsibility
/// to the caller; never serialize this repository as a public settings response.
#[derive(Clone, Eq, PartialEq)]
pub struct SettingValue(String);
impl SettingValue {
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for SettingValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SettingValue([REDACTED])")
    }
}
#[derive(Clone)]
pub struct Setting {
    id: i64,
    key: String,
    value: SettingValue,
    updated_at: SystemTime,
}
impl Setting {
    pub fn id(&self) -> i64 {
        self.id
    }
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn value(&self) -> &str {
        self.value.expose()
    }
    pub fn updated_at(&self) -> SystemTime {
        self.updated_at
    }
}
impl fmt::Debug for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Setting([REDACTED])")
    }
}
#[derive(Clone, Default)]
pub struct SettingsValues(BTreeMap<String, SettingValue>);
impl SettingsValues {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(SettingValue::expose)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.expose()))
    }
}
impl fmt::Debug for SettingsValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsValues")
            .field("entries", &self.len())
            .field("contents", &"[REDACTED]")
            .finish()
    }
}
#[derive(Clone, Copy)]
pub struct SettingWrite<'a> {
    key: &'a str,
    value: &'a str,
}
impl<'a> SettingWrite<'a> {
    pub fn new(key: &'a str, value: &'a str) -> Self {
        Self { key, value }
    }
}
impl fmt::Debug for SettingWrite<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SettingWrite([REDACTED])")
    }
}
/// Repository handle sharing the parent's bounded pool, admission and deadlines.
/// This is an internal persistence API, not a public settings DTO or service.
pub struct SettingsRepository<'a> {
    store: &'a LocalStore,
    limits: SettingsLimits,
}
impl LocalStore {
    /// Resource defaults never supply or initialize any setting values.
    pub fn settings(
        &self,
        limits: SettingsLimits,
    ) -> Result<SettingsRepository<'_>, SettingsError> {
        if !(1..=100).contains(&limits.key_bytes)
            || !(1..=4_194_304).contains(&limits.value_bytes)
            || !(1..=16_384).contains(&limits.query_rows)
            || !(1..=16_777_216).contains(&limits.input_bytes)
            || !(1..=16_777_216).contains(&limits.output_bytes)
        {
            return Err(SettingsError::InvalidLimits);
        }
        Ok(SettingsRepository {
            store: self,
            limits,
        })
    }
}
impl SettingsRepository<'_> {
    /// Absence is an error, while a stored empty value is a successful Setting.
    pub async fn get(&self, key: &str) -> Result<Setting, SettingsError> {
        self.validate_keys(&[key])?;
        self.run(Operation::Read(Some(&[key])))
            .await?
            .rows
            .into_iter()
            .next()
            .ok_or(SettingsError::NotFound)
    }
    pub async fn get_value(&self, key: &str) -> Result<SettingValue, SettingsError> {
        Ok(self.get(key).await?.value)
    }
    /// Missing keys are omitted; duplicates collapse like Go's result map.
    pub async fn get_many(&self, keys: &[&str]) -> Result<SettingsValues, SettingsError> {
        self.validate_keys(keys)?;
        if keys.is_empty() {
            return Ok(SettingsValues::default());
        }
        Ok(values(self.run(Operation::Read(Some(keys))).await?.rows))
    }
    /// Returns the complete map or an explicit bounds error, never a partial map.
    pub async fn get_all(&self) -> Result<SettingsValues, SettingsError> {
        Ok(values(self.run(Operation::Read(None)).await?.rows))
    }
    pub async fn set(&self, key: &str, value: &str) -> Result<(), SettingsError> {
        self.set_many(&[SettingWrite::new(key, value)]).await
    }
    /// One atomic statement/transaction, one timestamp for the whole batch.
    /// Duplicate keys are rejected because Go's input map cannot contain them.
    pub async fn set_many(&self, writes: &[SettingWrite<'_>]) -> Result<(), SettingsError> {
        if writes.len() > self.limits.query_rows {
            return Err(SettingsError::TooManyInputs);
        }
        let mut total = 0usize;
        let mut seen = std::collections::BTreeSet::new();
        for w in writes {
            self.validate_key(w.key)?;
            if w.key.is_empty() {
                return Err(SettingsError::EmptyKey);
            }
            if w.value.len() > self.limits.value_bytes {
                return Err(SettingsError::ValueTooLarge);
            }
            if w.value.contains('\0') {
                return Err(SettingsError::InvalidText);
            }
            add_bytes(&mut total, w.key.len(), self.limits.input_bytes)?;
            add_bytes(&mut total, w.value.len(), self.limits.input_bytes)?;
            if !seen.insert(w.key) {
                return Err(SettingsError::DuplicateKey);
            }
        }
        if !writes.is_empty() {
            self.run(Operation::Write(writes)).await?;
        }
        Ok(())
    }
    /// Idempotent hard delete, matching the original repository.
    pub async fn delete(&self, key: &str) -> Result<(), SettingsError> {
        self.validate_keys(&[key])?;
        self.run(Operation::Delete(key)).await?;
        Ok(())
    }
    /// Deletes the legacy key and records the verified administrator in one transaction.
    pub async fn revoke_legacy_admin_key(
        &self,
        user: &Identity,
        acknowledgement: &str,
        step_up_enabled: bool,
    ) -> Result<(), SettingsError> {
        self.run(Operation::RevokeLegacyAdminKey {
            user,
            acknowledgement,
            step_up_enabled,
        })
        .await?;
        Ok(())
    }

    /// Row existence, including empty values. Not the service's secret-configured
    /// policy, which may test nonempty or apply configuration fallback rules.
    pub async fn is_set(&self, key: &str) -> Result<bool, SettingsError> {
        self.validate_keys(&[key])?;
        Ok(self.run(Operation::Exists(key)).await?.exists)
    }
    fn validate_key(&self, key: &str) -> Result<(), SettingsError> {
        if key.len() > self.limits.key_bytes {
            return Err(SettingsError::KeyTooLarge);
        }
        if key.contains('\0') {
            return Err(SettingsError::InvalidText);
        }
        Ok(())
    }
    fn validate_keys(&self, keys: &[&str]) -> Result<(), SettingsError> {
        if keys.len() > self.limits.query_rows {
            return Err(SettingsError::TooManyInputs);
        }
        let mut total = 0;
        for key in keys {
            self.validate_key(key)?;
            add_bytes(&mut total, key.len(), self.limits.input_bytes)?;
        }
        Ok(())
    }
    async fn run(&self, operation: Operation<'_>) -> Result<Outcome, SettingsError> {
        let _admitted = self
            .store
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.store.limits.acquire_timeout, self.store.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        // Reuse the parent's cancellation-safe lease. No error/cancelled future
        // returns a potentially busy/transactional client to the shared pool.
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = tokio::time::timeout(
            self.store.limits.operation_timeout,
            transaction(
                lease.object.as_mut().expect("owned until drop"),
                self.limits,
                self.store.limits.statement_timeout,
                operation,
            ),
        )
        .await;
        match result {
            Ok(Ok(outcome)) => {
                lease.clean = true;
                Ok(outcome)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(SettingsError::OutcomeUnknown),
        }
    }
}
fn add_bytes(total: &mut usize, bytes: usize, limit: usize) -> Result<(), SettingsError> {
    *total = total
        .checked_add(bytes)
        .filter(|n| *n <= limit)
        .ok_or(SettingsError::InputTooLarge)?;
    Ok(())
}
fn values(rows: Vec<Setting>) -> SettingsValues {
    SettingsValues(rows.into_iter().map(|s| (s.key, s.value)).collect())
}
enum Operation<'a> {
    Read(Option<&'a [&'a str]>),
    Write(&'a [SettingWrite<'a>]),
    Delete(&'a str),
    RevokeLegacyAdminKey {
        user: &'a Identity,
        acknowledgement: &'a str,
        step_up_enabled: bool,
    },
    Exists(&'a str),
}
#[derive(Default)]
struct Outcome {
    rows: Vec<Setting>,
    exists: bool,
}
async fn transaction(
    client: &mut deadpool_postgres::Object,
    limits: SettingsLimits,
    statement_timeout: std::time::Duration,
    operation: Operation<'_>,
) -> Result<Outcome, SettingsError> {
    let tx = client.transaction().await.map_err(database_error)?;
    tx.batch_execute(&format!(
        "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
        statement_timeout.as_millis()
    ))
    .await
    .map_err(database_error)?;
    let outcome = match operation {
        Operation::Read(keys) => Outcome {
            rows: read_rows(&tx, limits, keys).await?,
            ..Outcome::default()
        },
        Operation::Write(writes) => {
            let keys: Vec<&str> = writes.iter().map(|w| w.key).collect();
            let values: Vec<&str> = writes.iter().map(|w| w.value).collect();
            let now = SystemTime::now();
            tx.execute("INSERT INTO public.settings(key,value,updated_at) SELECT k,v,$3 FROM unnest($1::text[],$2::text[]) AS batch(k,v) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",&[&keys,&values,&now]).await.map_err(database_error)?;
            Outcome::default()
        }
        Operation::Delete(key) => {
            tx.execute("DELETE FROM public.settings WHERE key=$1", &[&key])
                .await
                .map_err(database_error)?;
            Outcome::default()
        }
        Operation::RevokeLegacyAdminKey {
            user,
            acknowledgement,
            step_up_enabled,
        } => {
            let encrypted = user
                .totp_secret_encrypted
                .as_ref()
                .map(|secret| secret.expose_secret());
            let account = tx
                .query_opt(
                    "SELECT 1 FROM public.users WHERE id=$1 AND email=$2 AND password_hash=$3
                   AND deleted_at IS NULL AND status='active' AND role='admin'
                   AND (NOT $4 OR (totp_enabled AND totp_secret_encrypted IS NOT DISTINCT FROM $5))
                 FOR SHARE",
                    &[
                        &user.id,
                        &user.email,
                        &user.password_hash.expose_secret(),
                        &step_up_enabled,
                        &encrypted,
                    ],
                )
                .await
                .map_err(database_error)?;
            let ack_key = format!("admin_compliance_acknowledgement:{}", user.id);
            let current_ack = tx
                .query_opt(
                    "SELECT 1 FROM public.settings WHERE key=$1 AND value=$2 FOR SHARE",
                    &[&ack_key, &acknowledgement],
                )
                .await
                .map_err(database_error)?;
            let current_switch = tx.query_opt(
                "SELECT value='true' FROM public.settings WHERE key='step_up_enabled' FOR SHARE",
                &[],
            ).await.map_err(database_error)?;
            let current_step_up = current_switch
                .as_ref()
                .map(|row| row.try_get::<_, bool>(0))
                .transpose()
                .map_err(database_error)?
                .unwrap_or(false);
            if account.is_none() || current_ack.is_none() || current_step_up != step_up_enabled {
                return Err(SettingsError::AuthorizationChanged);
            }
            tx.execute("DELETE FROM public.settings WHERE key='admin_api_key'", &[])
                .await
                .map_err(database_error)?;
            tx.execute(
                "INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code)
                 VALUES($1,'admin','jwt','admin.admin_api_key.delete','DELETE','/api/v1/admin/settings/admin-api-key',200)",
                &[&user.id],
            ).await.map_err(database_error)?;
            Outcome::default()
        }
        Operation::Exists(key) => {
            let row = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM public.settings WHERE key=$1)",
                    &[&key],
                )
                .await
                .map_err(database_error)?;
            Outcome {
                exists: row.try_get(0).map_err(database_error)?,
                ..Outcome::default()
            }
        }
    };
    tx.commit()
        .await
        .map_err(|_| SettingsError::CommitOutcomeUnknown)?;
    Ok(outcome)
}
// Bound data on the server BEFORE it crosses the wire. The materialized CTE
// selects at most N+1 rows; oversize results become one metadata-only row.
// CASE also prevents a planner join choice from ever transmitting raw overflow.
const READ_SQL: &str = r#"
WITH selected AS MATERIALIZED (
    SELECT id,octet_length(key) AS kb,octet_length(value) AS vb FROM public.settings
    WHERE ($1::text[] IS NULL OR key=ANY($1::text[])) ORDER BY key LIMIT $2
), bounds AS (
    SELECT count(*)::bigint AS n,
           COALESCE(sum(kb::bigint+vb::bigint),0)::bigint AS bytes,
           COALESCE(bool_and(kb<=$3),true) AS keys_fit,
           COALESCE(bool_and(vb<=$4),true) AS values_fit FROM selected
)
SELECT b.n,b.bytes,b.keys_fit,b.values_fit,
       CASE WHEN b.n<=$5 AND b.bytes<=$6 AND b.keys_fit AND b.values_fit THEN s.id END,
       CASE WHEN b.n<=$5 AND b.bytes<=$6 AND b.keys_fit AND b.values_fit THEN s.key END,
       CASE WHEN b.n<=$5 AND b.bytes<=$6 AND b.keys_fit AND b.values_fit THEN s.value END,
       CASE WHEN b.n<=$5 AND b.bytes<=$6 AND b.keys_fit AND b.values_fit THEN s.updated_at END
FROM bounds b LEFT JOIN selected m
 ON b.n<=$5 AND b.bytes<=$6 AND b.keys_fit AND b.values_fit
LEFT JOIN public.settings s ON s.id=m.id
ORDER BY s.key
"#;
pub(crate) async fn read_rows(
    tx: &tokio_postgres::Transaction<'_>,
    limits: SettingsLimits,
    keys: Option<&[&str]>,
) -> Result<Vec<Setting>, SettingsError> {
    let rows = tx
        .query(
            READ_SQL,
            &[
                &keys,
                &(limits.query_rows as i64 + 1),
                &(limits.key_bytes as i32),
                &(limits.value_bytes as i32),
                &(limits.query_rows as i64),
                &(limits.output_bytes as i64),
            ],
        )
        .await
        .map_err(database_error)?;
    let mut result = Vec::new();
    for row in rows {
        let count: i64 = row.try_get(0).map_err(database_error)?;
        let bytes: i64 = row.try_get(1).map_err(database_error)?;
        let keys_fit: bool = row.try_get(2).map_err(database_error)?;
        let values_fit: bool = row.try_get(3).map_err(database_error)?;
        if count > limits.query_rows as i64 {
            return Err(SettingsError::TooManyRows);
        }
        if !keys_fit {
            return Err(SettingsError::KeyTooLarge);
        }
        if !values_fit {
            return Err(SettingsError::ValueTooLarge);
        }
        if bytes > limits.output_bytes as i64 {
            return Err(SettingsError::OutputTooLarge);
        }
        if count == 0 {
            continue;
        }
        result.push(Setting {
            id: row.try_get(4).map_err(database_error)?,
            key: row.try_get(5).map_err(database_error)?,
            value: SettingValue(row.try_get(6).map_err(database_error)?),
            updated_at: row.try_get(7).map_err(database_error)?,
        });
    }
    Ok(result)
}
