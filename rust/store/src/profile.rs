//! Internal bounded avatar/auth-identity records, never public serialization.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use std::{
    fmt,
    time::{Duration, SystemTime},
};
use tokio_postgres::{IsolationLevel, Row};

pub const MAX_PROFILE_FIELD_BYTES: usize = 16 * 1024;
pub const MAX_PROFILE_METADATA_BYTES: usize = 64 * 1024;
pub const MAX_PROFILE_TOTAL_BYTES: usize = 1024 * 1024;
pub const MAX_PROFILE_IDENTITIES: usize = 128;

#[derive(Clone, Default, Eq, PartialEq)]
pub struct ProfileExtras {
    pub avatar: Option<StoredAvatar>,
    pub identities: Vec<StoredAuthIdentity>,
}
#[derive(Clone, Eq, PartialEq)]
pub struct StoredAvatar {
    pub storage_provider: String,
    pub storage_key: String,
    pub url: String,
    pub content_type: String,
    pub byte_size: i64,
    pub sha256: String,
}
#[derive(Clone, Eq, PartialEq)]
pub struct StoredAuthIdentity {
    pub provider_type: String,
    pub provider_key: String,
    pub provider_subject: String,
    pub issuer: Option<String>,
    pub verified_at: Option<SystemTime>,
    pub metadata_json: String,
    pub created_at: SystemTime,
    pub updated_at: SystemTime,
}
macro_rules! redacted_debug {
    ($type:ty, $name:literal) => {
        impl fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!($name, "([REDACTED])"))
            }
        }
    };
}
redacted_debug!(ProfileExtras, "ProfileExtras");
redacted_debug!(StoredAvatar, "StoredAvatar");
redacted_debug!(StoredAuthIdentity, "StoredAuthIdentity");

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("profile extras exceed resource limit")]
    DataLimit,
    #[error("profile extras read timed out")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}
impl LocalStore {
    /// Users/existence/status are intentionally a separate caller-owned lookup.
    pub async fn profile_extras_by_id(&self, user_id: i64) -> Result<ProfileExtras, ProfileError> {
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
            profile_transaction(
                lease.object.as_mut().expect("owned until drop"),
                user_id,
                self.limits.statement_timeout,
            ),
        )
        .await;
        match result {
            Ok(Ok(extras)) => {
                lease.clean = true;
                Ok(extras)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(ProfileError::Timeout),
        }
    }
}

fn read_error(error: tokio_postgres::Error) -> ProfileError {
    ProfileError::Store(database_error(error))
}

async fn profile_transaction(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    statement_timeout: Duration,
) -> Result<ProfileExtras, ProfileError> {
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
    // Return only bounded scalar SIZE metadata first, never untrusted stored
    // strings/json. The same snapshot protects every subsequent content fetch.
    let avatar_sizes = tx
        .query(
            "SELECT octet_length(storage_provider)::bigint,octet_length(storage_key)::bigint,
          octet_length(url)::bigint,octet_length(content_type)::bigint,octet_length(sha256)::bigint
         FROM public.user_avatars WHERE user_id=$1 LIMIT 2",
            &[&user_id],
        )
        .await
        .map_err(read_error)?;
    if avatar_sizes.len() > 1 {
        return Err(ProfileError::DataLimit);
    }
    let mut total = 0usize;
    for row in &avatar_sizes {
        account_sizes(row, 5, None, &mut total)?;
    }
    let sentinel = i64::try_from(MAX_PROFILE_IDENTITIES + 1).expect("constant fits i64");
    let identity_sizes = tx
        .query(
            "SELECT octet_length(provider_type)::bigint,octet_length(provider_key)::bigint,
          octet_length(provider_subject)::bigint,COALESCE(octet_length(issuer),0)::bigint,
          octet_length(metadata::text)::bigint
         FROM public.auth_identities WHERE user_id=$1 ORDER BY id LIMIT $2",
            &[&user_id, &sentinel],
        )
        .await
        .map_err(read_error)?;
    if identity_sizes.len() > MAX_PROFILE_IDENTITIES {
        return Err(ProfileError::DataLimit);
    }
    for row in &identity_sizes {
        account_sizes(row, 5, Some(4), &mut total)?;
    }
    let avatar = if avatar_sizes.is_empty() {
        None
    } else {
        let row = tx
            .query_one(
                "SELECT storage_provider,storage_key,url,content_type,byte_size::bigint,sha256
             FROM public.user_avatars WHERE user_id=$1",
                &[&user_id],
            )
            .await
            .map_err(read_error)?;
        Some(StoredAvatar {
            storage_provider: row.try_get("storage_provider").map_err(read_error)?,
            storage_key: row.try_get("storage_key").map_err(read_error)?,
            url: row.try_get("url").map_err(read_error)?,
            content_type: row.try_get("content_type").map_err(read_error)?,
            byte_size: row.try_get("byte_size").map_err(read_error)?,
            sha256: row.try_get("sha256").map_err(read_error)?,
        })
    };
    let identity_rows = tx
        .query(
            "SELECT provider_type,provider_key,provider_subject,issuer,verified_at,
          metadata::text AS metadata_json,created_at,updated_at
         FROM public.auth_identities WHERE user_id=$1 ORDER BY id LIMIT $2",
            &[&user_id, &sentinel],
        )
        .await
        .map_err(read_error)?;
    // A snapshot makes a size/fetch row-count change impossible; still fail
    // closed if an unexpected database contract changes rather than truncate.
    if identity_rows.len() != identity_sizes.len() {
        return Err(ProfileError::DataLimit);
    }
    let identities = identity_rows
        .iter()
        .map(|row| {
            Ok(StoredAuthIdentity {
                provider_type: go_trim_space(
                    row.try_get::<_, &str>("provider_type")
                        .map_err(read_error)?,
                )
                .to_owned(),
                provider_key: go_trim_space(
                    row.try_get::<_, &str>("provider_key").map_err(read_error)?,
                )
                .to_owned(),
                provider_subject: go_trim_space(
                    row.try_get::<_, &str>("provider_subject")
                        .map_err(read_error)?,
                )
                .to_owned(),
                issuer: row.try_get("issuer").map_err(read_error)?,
                verified_at: row.try_get("verified_at").map_err(read_error)?,
                metadata_json: row.try_get("metadata_json").map_err(read_error)?,
                created_at: row.try_get("created_at").map_err(read_error)?,
                updated_at: row.try_get("updated_at").map_err(read_error)?,
            })
        })
        .collect::<Result<Vec<_>, ProfileError>>()?;
    tx.commit().await.map_err(read_error)?;
    Ok(ProfileExtras { avatar, identities })
}

fn account_sizes(
    row: &Row,
    fields: usize,
    metadata_index: Option<usize>,
    total: &mut usize,
) -> Result<(), ProfileError> {
    for index in 0..fields {
        let size = usize::try_from(row.try_get::<_, i64>(index).map_err(read_error)?)
            .map_err(|_| ProfileError::DataLimit)?;
        let limit = if metadata_index == Some(index) {
            MAX_PROFILE_METADATA_BYTES
        } else {
            MAX_PROFILE_FIELD_BYTES
        };
        if size > limit {
            return Err(ProfileError::DataLimit);
        }
        *total = total.checked_add(size).ok_or(ProfileError::DataLimit)?;
        if *total > MAX_PROFILE_TOTAL_BYTES {
            return Err(ProfileError::DataLimit);
        }
    }
    Ok(())
}

fn go_trim_space(text: &str) -> &str {
    text.trim_matches(|c| {
        matches!(c,
            '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{0085}' | '\u{00a0}' |
            '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' |
            '\u{202f}' | '\u{205f}' | '\u{3000}'
        )
    })
}
