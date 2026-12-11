//! Source-compatible user identity reads. This module is not an HTTP DTO.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use std::{
    fmt,
    time::{Duration, SystemTime},
};
use tokio_postgres::{IsolationLevel, Row, types::ToSql};

/// Maximum UTF-8 bytes accepted in a lookup input or a stored text field.
pub const MAX_IDENTITY_FIELD_BYTES: usize = 16 * 1024;
/// Larger relationships fail closed, rather than silently dropping permissions.
pub const MAX_ALLOWED_GROUPS: usize = 1024;

/// An authentication secret with deliberately redacted Debug and no serialization.
#[derive(Clone, Eq, PartialEq)]
pub struct SecretString(String);
impl SecretString {
    /// Own an internal secret without adding logging or serialization support.
    pub fn new(value: String) -> Self {
        Self(value)
    }
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Persistent user fields only. Derived token versions, avatars, group rates and
/// usage-cache fields are not columns of users and are intentionally absent.
#[derive(Clone, Eq, PartialEq)]
pub struct Identity {
    pub id: i64,
    pub email: String,
    pub password_hash: SecretString,
    pub role: String,
    pub status: String,
    pub balance: String,
    pub frozen_balance: String,
    pub concurrency: i32,
    pub username: String,
    pub notes: String,
    pub totp_secret_encrypted: Option<SecretString>,
    pub totp_enabled: bool,
    pub totp_enabled_at: Option<SystemTime>,
    pub signup_source: String,
    pub last_login_at: Option<SystemTime>,
    pub last_active_at: Option<SystemTime>,
    pub created_at: SystemTime,
    pub updated_at: SystemTime,
    pub deleted_at: Option<SystemTime>,
    pub restrict_public_groups: bool,
    pub balance_notify_enabled: bool,
    pub balance_notify_threshold_type: String,
    pub balance_notify_threshold: Option<String>,
    /// Original persistent JSON text, not a lossy reconstruction of a DTO.
    pub balance_notify_extra_emails: String,
    pub total_recharged: String,
    pub rpm_limit: i32,
    pub allowed_groups: Vec<i64>,
}
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("identity not found")]
    Missing,
    #[error("identity lookup ambiguous; service unavailable")]
    Ambiguous,
    #[error("identity input exceeds resource limit")]
    InvalidInput,
    #[error("identity data exceeds resource limit")]
    DataLimit,
    #[error("identity read timed out; service unavailable")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    /// Return a live (not soft-deleted) user, including disabled users.
    /// Authentication/status policy belongs to the caller, not this repository.
    pub async fn identity_by_id(&self, id: i64) -> Result<Identity, IdentityError> {
        self.read_identity(Lookup::Id(id)).await
    }

    /// Match the Go repository's LOWER(TRIM(email)) predicate. A normalized
    /// duplicate is a service-unavailable condition, never an arbitrary winner.
    pub async fn identity_by_email(&self, email: &str) -> Result<Identity, IdentityError> {
        if email.len() > MAX_IDENTITY_FIELD_BYTES {
            return Err(IdentityError::InvalidInput);
        }
        let normalized = normalize_email(email);
        let lookup = if normalized.is_empty() {
            // Go explicitly falls back to EmailEQ(original) for empty input.
            Lookup::ExactEmail(email)
        } else {
            Lookup::NormalizedEmail(&normalized)
        };
        self.read_identity(lookup).await
    }

    async fn read_identity(&self, lookup: Lookup<'_>) -> Result<Identity, IdentityError> {
        let _admitted = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        // Reuse the parent's quarantine: cancellation, timeout, SQL/data errors
        // (including Missing/Ambiguous) close the socket rather than recycle it.
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            identity_transaction(
                lease.object.as_mut().expect("owned until drop"),
                lookup,
                self.limits.statement_timeout,
            ),
        )
        .await;
        match result {
            Ok(Ok(identity)) => {
                lease.clean = true;
                Ok(identity)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(IdentityError::Timeout),
        }
    }
}

enum Lookup<'a> {
    Id(i64),
    ExactEmail(&'a str),
    NormalizedEmail(&'a str),
}

fn read_error(error: tokio_postgres::Error) -> IdentityError {
    IdentityError::Store(database_error(error))
}

async fn identity_transaction(
    client: &mut deadpool_postgres::Object,
    lookup: Lookup<'_>,
    statement_timeout: Duration,
) -> Result<Identity, IdentityError> {
    // Repeatable read is essential: READ COMMITTED could combine an old profile
    // with a newly committed permission relationship. This transaction never writes.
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
    let (sql, parameter): (&str, &(dyn ToSql + Sync)) = match &lookup {
        Lookup::Id(id) => (
            "SELECT id FROM public.users WHERE id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 2",
            id,
        ),
        Lookup::ExactEmail(email) => (
            "SELECT id FROM public.users WHERE email=$1 AND deleted_at IS NULL ORDER BY id LIMIT 2",
            email,
        ),
        Lookup::NormalizedEmail(email) => (
            "SELECT id FROM public.users WHERE LOWER(TRIM(email))=$1 AND deleted_at IS NULL ORDER BY id LIMIT 2",
            email,
        ),
    };
    // Two IDs are sufficient to prove ambiguity, without loading unbounded
    // matches or passwords. LIMIT is a sentinel, not permission truncation.
    let matches = tx.query(sql, &[parameter]).await.map_err(read_error)?;
    let row = match matches.as_slice() {
        [] => return Err(IdentityError::Missing),
        [row] => row,
        _ => return Err(IdentityError::Ambiguous),
    };
    let id: i64 = row.try_get(0).map_err(read_error)?;
    let identity = read_identity_row(&tx, id).await?;
    tx.commit().await.map_err(read_error)?;
    Ok(identity)
}

pub(crate) async fn read_identity_row(
    tx: &deadpool_postgres::Transaction<'_>,
    id: i64,
) -> Result<Identity, IdentityError> {
    // Check every variable-size field on the server BEFORE fetching its bytes.
    // The caller holds a repeatable-read snapshot or the updated user row lock.
    let bound = i32::try_from(MAX_IDENTITY_FIELD_BYTES).expect("constant fits i32");
    let bounded: bool = tx
        .query_one(
            "SELECT octet_length(email)<=$2 AND octet_length(password_hash)<=$2
          AND octet_length(role)<=$2 AND octet_length(status)<=$2
          AND octet_length(username)<=$2 AND octet_length(notes)<=$2
          AND COALESCE(octet_length(totp_secret_encrypted),0)<=$2
          AND octet_length(signup_source)<=$2
          AND octet_length(balance_notify_threshold_type)<=$2
          AND octet_length(balance_notify_extra_emails)<=$2
          AND octet_length(balance::text)<=$2 AND octet_length(frozen_balance::text)<=$2
          AND COALESCE(octet_length(balance_notify_threshold::text),0)<=$2
          AND octet_length(total_recharged::text)<=$2
         FROM public.users WHERE id=$1 AND deleted_at IS NULL",
            &[&id, &bound],
        )
        .await
        .map_err(read_error)?
        .try_get(0)
        .map_err(read_error)?;
    if !bounded {
        return Err(IdentityError::DataLimit);
    }
    let row = tx
        .query_one(
            "SELECT id,email,password_hash,role,status,balance::text,frozen_balance::text,
          concurrency,username,notes,totp_secret_encrypted,totp_enabled,totp_enabled_at,
          signup_source,last_login_at,last_active_at,created_at,updated_at,deleted_at,
          restrict_public_groups,balance_notify_enabled,balance_notify_threshold_type,
          balance_notify_threshold::text,balance_notify_extra_emails,total_recharged::text,rpm_limit
         FROM public.users WHERE id=$1 AND deleted_at IS NULL",
            &[&id],
        )
        .await
        .map_err(read_error)?;
    let mut identity = decode_identity(&row)?;
    let sentinel = i64::try_from(MAX_ALLOWED_GROUPS + 1).expect("constant fits i64");
    // Go reads the junction table directly, not groups or legacy allowed_groups.
    // Do not filter deleted/disabled groups, which would change repository data.
    let groups = tx.query(
        "SELECT group_id FROM public.user_allowed_groups WHERE user_id=$1 ORDER BY group_id LIMIT $2",
        &[&id, &sentinel],
    ).await.map_err(read_error)?;
    if groups.len() > MAX_ALLOWED_GROUPS {
        return Err(IdentityError::DataLimit);
    }
    identity.allowed_groups = groups
        .iter()
        .map(|row| row.try_get(0).map_err(read_error))
        .collect::<Result<_, _>>()?;
    Ok(identity)
}

fn decode_identity(row: &Row) -> Result<Identity, IdentityError> {
    Ok(Identity {
        id: row.try_get("id").map_err(read_error)?,
        email: row.try_get("email").map_err(read_error)?,
        password_hash: SecretString(row.try_get("password_hash").map_err(read_error)?),
        role: row.try_get("role").map_err(read_error)?,
        status: row.try_get("status").map_err(read_error)?,
        balance: row.try_get("balance").map_err(read_error)?,
        frozen_balance: row.try_get("frozen_balance").map_err(read_error)?,
        concurrency: row.try_get("concurrency").map_err(read_error)?,
        username: row.try_get("username").map_err(read_error)?,
        notes: row.try_get("notes").map_err(read_error)?,
        totp_secret_encrypted: row
            .try_get::<_, Option<String>>("totp_secret_encrypted")
            .map_err(read_error)?
            .map(SecretString),
        totp_enabled: row.try_get("totp_enabled").map_err(read_error)?,
        totp_enabled_at: row.try_get("totp_enabled_at").map_err(read_error)?,
        signup_source: row.try_get("signup_source").map_err(read_error)?,
        last_login_at: row.try_get("last_login_at").map_err(read_error)?,
        last_active_at: row.try_get("last_active_at").map_err(read_error)?,
        created_at: row.try_get("created_at").map_err(read_error)?,
        updated_at: row.try_get("updated_at").map_err(read_error)?,
        deleted_at: row.try_get("deleted_at").map_err(read_error)?,
        restrict_public_groups: row.try_get("restrict_public_groups").map_err(read_error)?,
        balance_notify_enabled: row.try_get("balance_notify_enabled").map_err(read_error)?,
        balance_notify_threshold_type: row
            .try_get("balance_notify_threshold_type")
            .map_err(read_error)?,
        balance_notify_threshold: row
            .try_get("balance_notify_threshold")
            .map_err(read_error)?,
        balance_notify_extra_emails: row
            .try_get("balance_notify_extra_emails")
            .map_err(read_error)?,
        total_recharged: row.try_get("total_recharged").map_err(read_error)?,
        rpm_limit: row.try_get("rpm_limit").map_err(read_error)?,
        allowed_groups: Vec::new(),
    })
}

pub(crate) fn normalize_email(email: &str) -> String {
    // Go strings.TrimSpace uses unicode.IsSpace, not SQL TRIM or zero-width
    // characters. Keep this explicit rather than inheriting an unrelated trim API.
    email
        .trim_matches(|c| {
            matches!(c,
                '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{0085}' | '\u{00a0}' |
                '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' |
                '\u{202f}' | '\u{205f}' | '\u{3000}'
            )
        })
        .chars()
        // Go unicode.ToLower is simple one-rune mapping: notably U+0130 -> i.
        // Per-char lowering also avoids String::to_lowercase's final-sigma rule.
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}
