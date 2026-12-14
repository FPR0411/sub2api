//! Internal bounded avatar/auth-identity records, never public serialization.
mod email_binding;
mod first_bind;
mod pending_exchange;
pub use pending_exchange::PendingExchange;
mod pending_linuxdo;
mod pending_logout;
pub use pending_linuxdo::{
    LinuxDoFixtureBindLogin, LinuxDoFixtureChoice, LinuxDoFixtureIntent, LinuxDoFixtureReceipt,
    LinuxDoFixtureSignup, PendingLinuxDoFixture, linuxdo_avatar_allowed,
};
mod sessions;
pub use sessions::{SessionAudit, SessionEvent};
mod unbind;
pub use unbind::UnbindResult;

use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error,
    identity::{Identity, IdentityError, normalize_email, read_identity_row},
};
use std::{
    fmt,
    time::{Duration, SystemTime},
};
use tokio_postgres::{IsolationLevel, Row};

pub const MAX_PROFILE_FIELD_BYTES: usize = 16 * 1024;
pub const MAX_AVATAR_URL_BYTES: usize = 32 * 1024;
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

impl StoredAvatar {
    /// Build a remote reference without fetching content. Callers first validate
    /// the URL according to the profile or provider-specific rules.
    pub fn remote_url(url: &str) -> Self {
        Self {
            storage_provider: "remote_url".into(),
            storage_key: String::new(),
            url: url.into(),
            content_type: String::new(),
            byte_size: 0,
            sha256: String::new(),
        }
    }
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
    #[error("profile operation timed out")]
    Timeout,
    #[error("profile owner no longer active")]
    Missing,
    #[error("linked user is inactive")]
    InactiveOwner,
    #[error("ambiguous normalized fixture email")]
    AmbiguousEmail,
    #[error("invalid sign-in provider")]
    InvalidProvider,
    #[error("cannot remove the last sign-in method")]
    LastSignInMethod,
    #[error("identity belongs to another user")]
    IdentityConflict,
    #[error("the authenticated credential changed before the update")]
    CredentialsChanged,
    #[error("subscription group unavailable for first bind")]
    GrantUnavailable,
    #[error("binding requires an administrator")]
    BindAdminOnly,
    #[error("binding requires second factor")]
    BindSecondFactor,
    #[error("profile update outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Registration(#[from] crate::registration::RegistrationError),
    #[error(transparent)]
    Store(#[from] StoreError),
}
pub struct ProfilePatch<'a> {
    pub username: Option<&'a str>,
    pub balance_notify_enabled: Option<bool>,
    pub balance_notify_threshold: Option<f64>,
    // None keeps the stored avatar. Some(None) deletes it.
    pub avatar: Option<Option<&'a StoredAvatar>>,
}

impl LocalStore {
    // Both binding and removal require a fresh snapshot after waiting for
    // locks. Return a lease to the pool only after confirmed commit/rollback.
    async fn identity_write<T>(
        &self,
        write: impl AsyncFnOnce(&deadpool_postgres::Transaction<'_>) -> Result<T, ProfileError>,
    ) -> Result<T, ProfileError> {
        self.identity_write_retained(write)
            .await
            .map(|(value, _, _)| value)
    }

    // Post-commit signup stages can continue on the same admission and clean
    // lease. Neither is handed back on rollback or unconfirmed commit.
    async fn identity_write_retained<T>(
        &self,
        write: impl AsyncFnOnce(&deadpool_postgres::Transaction<'_>) -> Result<T, ProfileError>,
    ) -> Result<(T, QuarantinedClient, tokio::sync::OwnedSemaphorePermit), ProfileError> {
        let slot = self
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
        let client = lease.object.as_mut().expect("owned until drop");
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = client
                .build_transaction()
                .isolation_level(IsolationLevel::ReadCommitted)
                .start()
                .await
                .map_err(read_error)?;
            crate::registration::configure_transaction(&tx, self.limits.statement_timeout).await?;
            let result = write(&tx).await;
            if result.is_ok() {
                tx.commit()
                    .await
                    .map_err(|_| ProfileError::OutcomeUnknown)?;
            } else {
                tx.rollback().await.map_err(read_error)?;
            }
            Ok::<_, ProfileError>(result)
        })
        .await
        .map_err(|_| ProfileError::OutcomeUnknown)??;
        lease.clean = true;
        Ok((result?, lease, slot))
    }

    pub async fn update_profile(
        &self,
        user_id: i64,
        patch: ProfilePatch<'_>,
    ) -> Result<(Identity, ProfileExtras), ProfileError> {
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
        let client = lease.object.as_mut().expect("owned until drop");
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            for _ in 0..2 {
                match update_transaction(client, user_id, &patch, self.limits.statement_timeout)
                    .await
                {
                    Err(ProfileError::Store(StoreError::Database(state))) if state == "40001" => {}
                    result => return result,
                }
            }
            update_transaction(client, user_id, &patch, self.limits.statement_timeout).await
        })
        .await
        .map_err(|_| ProfileError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(result)
    }

    pub async fn change_password(
        &self,
        user: &Identity,
        replacement: &str,
    ) -> Result<(), ProfileError> {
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
        let client = lease.object.as_mut().expect("owned until drop");
        tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = client.transaction().await.map_err(read_error)?;
            tx.batch_execute(&format!(
                "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
                self.limits.statement_timeout.as_millis(),
            )).await.map_err(read_error)?;
            // PostgreSQL rechecks the hash and email after waiting on a concurrent writer.
            let changed = tx.query_opt(
                "UPDATE public.users SET password_hash=$4,updated_at=statement_timestamp()
                WHERE id=$1 AND email=$2 AND password_hash=$3 AND deleted_at IS NULL AND status='active'
                RETURNING role",
                &[&user.id,&user.email,&user.password_hash.expose_secret(),&replacement],
            ).await.map_err(read_error)?;
            let role = changed.as_ref().ok_or(ProfileError::CredentialsChanged)?
                .try_get::<_,&str>(0).map_err(read_error)?;
            ensure_email_identity(&tx, user.id, &user.email, "user_repo_update").await?;
            insert_user_audit(&tx, user.id, role, "user.password.update", "PUT", "/api/v1/user/password").await?;
            tx.commit().await.map_err(|_| ProfileError::OutcomeUnknown)
        }).await.map_err(|_| ProfileError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(())
    }

    pub async fn enable_totp(&self, user: &Identity, encrypted: &str) -> Result<(), ProfileError> {
        if encrypted.is_empty() || encrypted.len() > 512 {
            return Err(ProfileError::DataLimit);
        }
        self.write_totp_enrollment(user, Some(encrypted)).await
    }

    pub async fn disable_totp(&self, user: &Identity) -> Result<(), ProfileError> {
        self.write_totp_enrollment(user, None).await
    }

    async fn write_totp_enrollment(
        &self,
        user: &Identity,
        replacement: Option<&str>,
    ) -> Result<(), ProfileError> {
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
        let client = lease.object.as_mut().expect("owned until drop");
        tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = client.transaction().await.map_err(read_error)?;
            tx.batch_execute(&format!(
                "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
                self.limits.statement_timeout.as_millis(),
            )).await.map_err(read_error)?;
            let password_hash = user.password_hash.expose_secret();
            let (changed, action, path) = if let Some(encrypted) = replacement {
                let row = tx.query_opt(
                    "UPDATE public.users SET totp_enabled=true,totp_secret_encrypted=$4,
                       totp_enabled_at=statement_timestamp(),updated_at=statement_timestamp()
                     WHERE id=$1 AND email=$2 AND password_hash=$3 AND deleted_at IS NULL AND status='active'
                       AND NOT totp_enabled AND EXISTS (SELECT 1 FROM public.settings WHERE key='totp_enabled' AND value='true')
                     RETURNING role",
                    &[&user.id, &user.email, &password_hash, &encrypted],
                ).await.map_err(read_error)?;
                (row, "user.totp.enable.create", "/api/v1/user/totp/enable")
            } else {
                let previous_secret = user.totp_secret_encrypted.as_ref().map(|secret| secret.expose_secret());
                let row = tx.query_opt(
                    "UPDATE public.users SET totp_enabled=false,totp_secret_encrypted=NULL,
                       totp_enabled_at=NULL,updated_at=statement_timestamp()
                     WHERE id=$1 AND email=$2 AND password_hash=$3 AND deleted_at IS NULL AND status='active'
                       AND totp_enabled AND totp_secret_encrypted IS NOT DISTINCT FROM $4
                       AND totp_enabled_at IS NOT DISTINCT FROM $5
                     RETURNING role",
                    &[&user.id, &user.email, &password_hash, &previous_secret, &user.totp_enabled_at],
                ).await.map_err(read_error)?;
                (row, "user.totp.disable.create", "/api/v1/user/totp/disable")
            };
            let role: &str = changed.as_ref().ok_or(ProfileError::CredentialsChanged)?.try_get(0).map_err(read_error)?;
            insert_user_audit(&tx, user.id, role, action, "POST", path).await?;
            tx.commit().await.map_err(|_| ProfileError::OutcomeUnknown)
        }).await.map_err(|_| ProfileError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(())
    }

    /// Best-effort activity update for a completed login using the authenticated credentials.
    pub async fn record_successful_login(&self, user: &Identity) -> Result<(), ProfileError> {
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
        let client = lease.object.as_mut().expect("owned until drop");
        let subject = email_identity_subject(&user.email);
        let source = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = client.transaction().await.map_err(read_error)?;
            crate::registration::configure_transaction(&tx, self.limits.statement_timeout).await?;
            // Capture only an already-owned identity, before any login backfill.
            let updated = tx.query_opt(
                "UPDATE public.users SET
                   last_login_at=GREATEST(last_login_at,statement_timestamp()),
                   last_active_at=GREATEST(last_active_at,statement_timestamp()),
                   updated_at=GREATEST(updated_at,statement_timestamp())
                 WHERE id=$1 AND email=$2 AND password_hash=$3 AND deleted_at IS NULL AND status='active'
                 RETURNING (SELECT CASE WHEN octet_length(i.metadata->>'source') <= $5 THEN i.metadata->>'source' END
                            FROM public.auth_identities i WHERE i.user_id=$1 AND i.provider_type='email'
                              AND i.provider_key='email' AND i.provider_subject=$4)",
                &[&user.id, &user.email, &user.password_hash.expose_secret(), &subject, &(MAX_PROFILE_METADATA_BYTES as i32)],
            ).await.map_err(read_error)?;
            let mut source: Option<String> = None;
            if let (Some(row), Some(subject)) = (updated, subject.as_deref()) {
                source = row.try_get(0).map_err(read_error)?;
                if source.is_none() {
                    insert_email_identity(&tx, user.id, subject, "auth_service_login_backfill").await?;
                }
            }
            tx.commit().await.map_err(|_| ProfileError::OutcomeUnknown)?;
            Ok::<_, ProfileError>(source)
        }).await.map_err(|_| ProfileError::OutcomeUnknown)??;
        if let (Some(subject), Some(source)) = (subject, source)
            && source.trim() == "auth_service_dual_write"
        {
            let grant = first_bind::grant(
                client,
                user,
                &subject,
                &source,
                &self.server_timezone,
                self.limits.statement_timeout,
            );
            if !matches!(
                tokio::time::timeout(self.limits.operation_timeout, grant).await,
                Ok(Ok(()))
            ) {
                // Keep the activity commit; do not recycle an uncertain connection.
                eprintln!("Unable to confirm email first-bind defaults");
                return Ok(());
            }
        }
        lease.clean = true;
        Ok(())
    }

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

// Shared by the regular profile update and the local OAuth binding. The
// caller owns the transaction and must already hold the user row lock.
async fn upsert_avatar(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    avatar: &StoredAvatar,
) -> Result<(), ProfileError> {
    let size = i32::try_from(avatar.byte_size).map_err(|_| ProfileError::DataLimit)?;
    if avatar.url.len() > MAX_AVATAR_URL_BYTES {
        return Err(ProfileError::DataLimit);
    }
    let changed = tx.execute(
        "INSERT INTO public.user_avatars(user_id,storage_provider,storage_key,url,content_type,byte_size,sha256)
         VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(user_id) DO UPDATE SET
           storage_provider=EXCLUDED.storage_provider,storage_key=EXCLUDED.storage_key,
           url=EXCLUDED.url,content_type=EXCLUDED.content_type,byte_size=EXCLUDED.byte_size,
           sha256=EXCLUDED.sha256,updated_at=statement_timestamp()",
        &[
            &user_id, &avatar.storage_provider, &avatar.storage_key, &avatar.url,
            &avatar.content_type, &size, &avatar.sha256,
        ],
    ).await.map_err(read_error)?;
    if changed != 1 {
        return Err(ProfileError::Missing);
    }
    Ok(())
}

async fn update_transaction(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    patch: &ProfilePatch<'_>,
    statement_timeout: Duration,
) -> Result<(Identity, ProfileExtras), ProfileError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .await
        .map_err(read_error)?;
    tx.batch_execute(&format!(
        "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
        statement_timeout.as_millis(),
    ))
    .await
    .map_err(read_error)?;
    let updated = tx
        .execute(
            "UPDATE public.users SET username=COALESCE($2,username),
         balance_notify_enabled=COALESCE($3,balance_notify_enabled),
         balance_notify_threshold=CASE WHEN $4::float8 IS NULL THEN balance_notify_threshold
             WHEN $4<=0 THEN NULL ELSE $4::numeric END,
         updated_at=statement_timestamp()
         WHERE id=$1 AND deleted_at IS NULL AND status='active'",
            &[
                &user_id,
                &patch.username,
                &patch.balance_notify_enabled,
                &patch.balance_notify_threshold,
            ],
        )
        .await
        .map_err(read_error)?;
    if updated == 0 {
        return Err(ProfileError::Missing);
    }
    let user = read_identity_row(&tx, user_id).await?;
    match patch.avatar {
        Some(Some(avatar)) => upsert_avatar(&tx, user_id, avatar).await?,
        Some(None) => {
            tx.execute(
                "DELETE FROM public.user_avatars WHERE user_id=$1",
                &[&user_id],
            )
            .await
            .map_err(read_error)?;
        }
        None => {}
    }
    ensure_email_identity(&tx, user_id, &user.email, "user_repo_update").await?;
    let extras = read_profile_extras(&tx, user_id).await?;
    insert_user_audit(
        &tx,
        user_id,
        &user.role,
        "user.update",
        "PUT",
        "/api/v1/user",
    )
    .await?;
    tx.commit().await.map_err(|error| {
        if error.code().is_some_and(|code| code.code() == "40001") {
            read_error(error)
        } else {
            ProfileError::OutcomeUnknown
        }
    })?;
    Ok((user, extras))
}

pub fn email_identity_subject(email: &str) -> Option<String> {
    let subject = normalize_email(email);
    let synthetic = [
        "@linuxdo-connect.invalid",
        "@oidc-connect.invalid",
        "@wechat-connect.invalid",
        "@dingtalk-connect.invalid",
    ];
    (!subject.is_empty() && !synthetic.iter().any(|suffix| subject.ends_with(suffix)))
        .then_some(subject)
}

async fn insert_email_identity(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    subject: &str,
    source: &str,
) -> Result<(), ProfileError> {
    tx.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,verified_at,metadata)
         VALUES($1,'email','email',$2,statement_timestamp(),jsonb_build_object('source',$3::text))
         ON CONFLICT(provider_type,provider_key,provider_subject) DO NOTHING",
        &[&user_id, &subject, &source],
    ).await.map_err(read_error)?;
    Ok(())
}

async fn ensure_email_identity(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    email: &str,
    source: &str,
) -> Result<(), ProfileError> {
    if let Some(subject) = email_identity_subject(email) {
        insert_email_identity(tx, user_id, &subject, source).await?;
        let owner: i64 = tx
            .query_one(
                "SELECT user_id FROM public.auth_identities WHERE provider_type='email'
                 AND provider_key='email' AND provider_subject=$1 FOR UPDATE",
                &[&subject],
            )
            .await
            .map_err(read_error)?
            .try_get(0)
            .map_err(read_error)?;
        if owner != user_id {
            return Err(ProfileError::IdentityConflict);
        }
    }
    Ok(())
}

async fn insert_user_audit(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    role: &str,
    action: &str,
    method: &str,
    path: &str,
) -> Result<(), ProfileError> {
    tx.execute(
        "INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code)
         VALUES($1,$2,'jwt',$3,$4,$5,200)",
        &[&user_id,&role,&action,&method,&path],
    ).await.map_err(read_error)?;
    Ok(())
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
    let extras = read_profile_extras(&tx, user_id).await?;
    tx.commit().await.map_err(read_error)?;
    Ok(extras)
}

async fn read_profile_extras(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
) -> Result<ProfileExtras, ProfileError> {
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
        account_sizes(row, 5, 2, MAX_AVATAR_URL_BYTES, &mut total)?;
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
        account_sizes(row, 5, 4, MAX_PROFILE_METADATA_BYTES, &mut total)?;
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
    Ok(ProfileExtras { avatar, identities })
}

fn account_sizes(
    row: &Row,
    fields: usize,
    large_field_index: usize,
    large_field_limit: usize,
    total: &mut usize,
) -> Result<(), ProfileError> {
    for index in 0..fields {
        let size = usize::try_from(row.try_get::<_, i64>(index).map_err(read_error)?)
            .map_err(|_| ProfileError::DataLimit)?;
        let limit = if large_field_index == index {
            large_field_limit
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

/// Which Go endpoint requested an existing-account suggestion. Neither path
/// establishes ownership; only send-code requires CAPTCHA before lookup.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PendingAccountAction {
    SendCode,
    CreateAccount,
}
