//! WebAuthn persistence, not a WebAuthn verifier. The caller checks the RP,
//! one-shot challenge, password/UV and signature outside the pool lease. Only
//! verified Go-compatible credentials (never the HTTP body) cross this boundary.
use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error,
    identity::{Identity, IdentityError, read_identity_row},
    registration::configure_transaction,
    self_passkeys::PasskeySummary,
};
use deadpool_postgres::Transaction;
use serde_json::Value;
use std::time::SystemTime;
use tokio::time::timeout;
use tokio_postgres::IsolationLevel;

const MAX_CREDENTIALS: i64 = 1024;
const MAX_ID_BYTES: usize = 1023;
const MAX_DATA_BYTES: usize = 128 * 1024;

// Deliberately not Debug/Serialize: handles and credential material are private.
pub struct RegistrationData {
    pub user_handle: Vec<u8>,
    pub exclusions: Vec<ExcludedCredential>,
}

pub struct ExcludedCredential {
    pub credential_id: Vec<u8>,
    pub transports: Vec<String>,
}

pub struct LoginCredential {
    pub user: Identity,
    pub credential_data: Value,
    row_id: i64,
    credential_id: Vec<u8>,
    user_handle: Vec<u8>,
    original_json: String,
    updated_at: SystemTime,
}

#[derive(Debug, thiserror::Error)]
pub enum CeremonyError {
    #[error("passkey authentication is not enabled")]
    Disabled,
    #[error("backend mode requires an administrator")]
    BackendMode,
    #[error("passkey account changed")]
    StaleIdentity,
    #[error("passkey verification failed")]
    Invalid,
    #[error("passkey already registered")]
    Exists,
    #[error("passkey resource limit exceeded")]
    DataLimit,
    #[error("passkey operation timed out; outcome unknown")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    async fn ceremony_transaction<T>(
        &self,
        read_only: bool,
        operation: impl AsyncFnOnce(&Transaction<'_>) -> Result<T, CeremonyError>,
    ) -> Result<T, CeremonyError> {
        let _permit = self.admission.try_acquire().map_err(|_| StoreError::Busy)?;
        let object = timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let client = lease.object.as_mut().expect("owned until drop");
        let result = timeout(self.limits.operation_timeout, async {
            let tx = client
                .build_transaction()
                .read_only(read_only)
                .isolation_level(if read_only {
                    IsolationLevel::RepeatableRead
                } else {
                    IsolationLevel::ReadCommitted
                })
                .start()
                .await
                .map_err(database_error)?;
            configure_transaction(&tx, self.limits.statement_timeout).await?;
            let result = operation(&tx).await;
            if result.is_err() {
                tx.rollback().await.map_err(database_error)?;
            } else {
                tx.commit()
                    .await
                    .map_err(|_| StoreError::CommitOutcomeUnknown)?;
            }
            Ok::<_, StoreError>(result)
        })
        .await
        .map_err(|_| CeremonyError::Timeout)??;
        lease.clean = true;
        result
    }

    /// `owner` must be the exact identity whose password was verified. Reuse a
    /// previously issued handle, including valid legacy handles of 16–64 bytes.
    pub async fn begin_passkey_registration(
        &self,
        owner: &Identity,
        candidate: &[u8; 32],
    ) -> Result<RegistrationData, CeremonyError> {
        self.ceremony_transaction(false, async |tx| {
            lock_owner(tx, owner).await?;
            tx.execute(
                "INSERT INTO public.passkey_user_handles(user_id,user_handle) VALUES($1,$2)
                 ON CONFLICT(user_id) DO NOTHING",
                &[&owner.id, &&candidate[..]],
            )
            .await
            .map_err(database_error)?;
            let user_handle = locked_handle(tx, owner.id).await?;
            // Never load public keys, attestations or full JSON for exclusions.
            let rows = tx.query(
                "SELECT CASE WHEN octet_length(credential_id) BETWEEN 1 AND $2 THEN credential_id END,
                        CASE WHEN octet_length(COALESCE(credential_data->'transport','[]'::jsonb)::text)<=1024
                             THEN COALESCE(credential_data->'transport','[]'::jsonb)::text END
                 FROM public.passkey_credentials WHERE user_id=$1
                 ORDER BY created_at DESC,id DESC LIMIT $3",
                &[&owner.id, &(MAX_ID_BYTES as i32), &MAX_CREDENTIALS],
            ).await.map_err(database_error)?;
            if rows.len() >= MAX_CREDENTIALS as usize {
                return Err(CeremonyError::DataLimit);
            }
            let mut exclusions = Vec::with_capacity(rows.len());
            for row in rows {
                let credential_id = row.try_get::<_, Option<Vec<u8>>>(0).map_err(database_error)?
                    .ok_or(CeremonyError::DataLimit)?;
                let raw = row.try_get::<_, Option<String>>(1).map_err(database_error)?
                    .ok_or(CeremonyError::DataLimit)?;
                let transports = serde_json::from_str::<Option<Vec<String>>>(&raw)
                    .map_err(|_| CeremonyError::Invalid)?.unwrap_or_default();
                exclusions.push(ExcludedCredential { credential_id, transports });
            }
            Ok(RegistrationData { user_handle, exclusions })
        }).await
    }

    /// The session must bind the enrollment identity/version and handle from
    /// begin. The SQL predicate additionally binds Go's encoded ID to the bytea.
    pub async fn finish_passkey_registration(
        &self,
        owner: &Identity,
        user_handle: &[u8],
        credential_id: &[u8],
        name: &str,
        credential_data: &Value,
    ) -> Result<PasskeySummary, CeremonyError> {
        check_ids(credential_id, user_handle)?;
        let data = encode_credential(credential_data)?;
        let name: String = name.trim().chars().take(100).collect();
        let name = if name.is_empty() { "Passkey" } else { &name };
        self.ceremony_transaction(false, async |tx| {
            lock_owner(tx, owner).await?;
            if locked_handle(tx, owner.id).await? != user_handle {
                return Err(CeremonyError::Invalid);
            }
            let full = tx.query_opt(
                "SELECT 1 FROM public.passkey_credentials WHERE user_id=$1 OFFSET $2 LIMIT 1",
                &[&owner.id, &(MAX_CREDENTIALS - 1)],
            ).await.map_err(database_error)?;
            if full.is_some() {
                return Err(CeremonyError::DataLimit);
            }
            let row = tx.query_opt(
                r#"WITH input AS (SELECT $4::text::jsonb AS data,
                       replace(encode($2::bytea,'base64'),chr(10),'') AS encoded)
                   INSERT INTO public.passkey_credentials(user_id,credential_id,name,credential_data)
                   SELECT $1,$2,$3,data FROM input
                   WHERE data->>'id' IN (encoded,translate(rtrim(encoded,'='),'+/','-_'))
                     AND octet_length(data::text)<=$5
                   ON CONFLICT(credential_id) DO NOTHING
                   RETURNING id,name,
                     rtrim(rtrim(to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US'),'0'),'.') || 'Z'"#,
                &[&owner.id, &credential_id, &name, &data, &(MAX_DATA_BYTES as i32)],
            ).await.map_err(database_error)?;
            let Some(row) = row else {
                let duplicate = tx.query_opt(
                    "SELECT 1 FROM public.passkey_credentials WHERE credential_id=$1",
                    &[&credential_id],
                ).await.map_err(database_error)?;
                return Err(if duplicate.is_some() { CeremonyError::Exists } else { CeremonyError::Invalid });
            };
            audit(tx, owner, false).await?;
            Ok(PasskeySummary {
                id: row.try_get(0).map_err(database_error)?,
                name: row.try_get(1).map_err(database_error)?,
                created_at: row.try_get(2).map_err(database_error)?,
                last_used_at: None,
                backup: credential_data["flags"]["backupState"].as_bool().unwrap_or(false),
            })
        }).await
    }

    /// Bind discovery to BOTH opaque identifiers, never an email or client user
    /// ID. Release the snapshot before the caller performs signature verification.
    pub async fn passkey_login_credential(
        &self,
        credential_id: &[u8],
        user_handle: &[u8],
    ) -> Result<LoginCredential, CeremonyError> {
        check_ids(credential_id, user_handle)?;
        self.ceremony_transaction(true, async |tx| {
            let row = tx.query_opt(
                "SELECT c.id,c.user_id,c.credential_data::text,c.updated_at
                 FROM public.passkey_credentials c
                 JOIN public.passkey_user_handles h ON h.user_id=c.user_id
                 JOIN public.users u ON u.id=c.user_id AND u.deleted_at IS NULL AND u.status='active'
                 WHERE c.credential_id=$1 AND h.user_handle=$2 AND octet_length(c.credential_data::text)<=$3
                   AND c.credential_data->>'id' IN (replace(encode($1::bytea,'base64'),chr(10),''),
                         translate(rtrim(replace(encode($1::bytea,'base64'),chr(10),''),'='),'+/','-_'))",
                &[&credential_id, &user_handle, &(MAX_DATA_BYTES as i32)],
            ).await.map_err(database_error)?.ok_or(CeremonyError::Invalid)?;
            let user = read_identity_row(tx, row.try_get(1).map_err(database_error)?).await
                .map_err(|e| match e {
                    IdentityError::Store(err) => CeremonyError::Store(err),
                    IdentityError::DataLimit => CeremonyError::DataLimit,
                    _ => CeremonyError::Invalid,
                })?;
            let original_json: String = row.try_get(2).map_err(database_error)?;
            let credential_data = serde_json::from_str(&original_json).map_err(|_| CeremonyError::Invalid)?;
            Ok(LoginCredential {
                user, credential_data,
                row_id: row.try_get(0).map_err(database_error)?,
                credential_id: credential_id.to_vec(),
                user_handle: user_handle.to_vec(),
                original_json,
                updated_at: row.try_get(3).map_err(database_error)?,
            })
        }).await
    }

    /// Only after verification. Do not issue a token until this commit succeeds.
    /// The private prior JSON and monotonically increasing row version prevent
    /// stale writes even for authenticators which always report counter zero.
    pub async fn finish_passkey_login(
        &self,
        snapshot: &LoginCredential,
        credential_data: &Value,
    ) -> Result<(), CeremonyError> {
        let data = encode_credential(credential_data)?;
        let original: Value =
            serde_json::from_str(&snapshot.original_json).map_err(|_| CeremonyError::Invalid)?;
        if original["id"] != credential_data["id"]
            || original["publicKey"] != credential_data["publicKey"]
            || counter(credential_data)? < counter(&original)?
        {
            return Err(CeremonyError::Invalid);
        }
        let owner = &snapshot.user;
        self.ceremony_transaction(false, async |tx| {
            lock_owner(tx, owner).await?;
            if locked_handle(tx, owner.id).await? != snapshot.user_handle {
                return Err(CeremonyError::Invalid);
            }
            // UPDATE locks and re-evaluates the entire predicate after a concurrent change.
            let changed = tx.execute(
                "UPDATE public.passkey_credentials SET credential_data=$6::text::jsonb,
                    last_used_at=GREATEST(last_used_at,statement_timestamp()),
                    updated_at=GREATEST(updated_at+interval '1 microsecond',statement_timestamp())
                 WHERE id=$1 AND user_id=$2 AND credential_id=$3 AND updated_at=$4
                   AND credential_data=$5::text::jsonb AND octet_length($6::text::jsonb::text)<=$7",
                &[&snapshot.row_id, &owner.id, &snapshot.credential_id, &snapshot.updated_at,
                  &snapshot.original_json, &data, &(MAX_DATA_BYTES as i32)],
            ).await.map_err(database_error)?;
            if changed != 1 {
                return Err(CeremonyError::Invalid);
            }
            if tx.execute(
                "UPDATE public.users SET last_login_at=GREATEST(last_login_at,statement_timestamp()),
                    last_active_at=GREATEST(last_active_at,statement_timestamp()),
                    updated_at=GREATEST(updated_at,statement_timestamp()) WHERE id=$1",
                &[&owner.id],
            ).await.map_err(database_error)? != 1 {
                return Err(CeremonyError::StaleIdentity);
            }
            audit(tx, owner, true).await
        }).await
    }
}

fn check_ids(id: &[u8], handle: &[u8]) -> Result<(), CeremonyError> {
    if !(1..=MAX_ID_BYTES).contains(&id.len()) || !(16..=64).contains(&handle.len()) {
        return Err(CeremonyError::Invalid);
    }
    Ok(())
}

fn counter(data: &Value) -> Result<u32, CeremonyError> {
    let Some(count) = data.pointer("/authenticator/signCount") else {
        return Ok(0);
    };
    count
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(CeremonyError::Invalid)
}

fn encode_credential(data: &Value) -> Result<String, CeremonyError> {
    if !data["id"].as_str().is_some_and(|s| !s.is_empty())
        || !data["publicKey"].as_str().is_some_and(|s| !s.is_empty())
    {
        return Err(CeremonyError::Invalid);
    }
    counter(data)?;
    let encoded = serde_json::to_string(data).map_err(|_| CeremonyError::Invalid)?;
    if encoded.len() > MAX_DATA_BYTES {
        return Err(CeremonyError::DataLimit);
    }
    Ok(encoded)
}

async fn lock_owner(tx: &Transaction<'_>, owner: &Identity) -> Result<(), CeremonyError> {
    if tx
        .query_opt(
            "SELECT 1 FROM public.users WHERE id=$1 AND email=$2 AND password_hash=$3 AND role=$4
          AND status='active' AND deleted_at IS NULL FOR UPDATE",
            &[
                &owner.id,
                &owner.email,
                &owner.password_hash.expose_secret(),
                &owner.role,
            ],
        )
        .await
        .map_err(database_error)?
        .is_none()
    {
        return Err(CeremonyError::StaleIdentity);
    }
    // The deployment RP gate is the caller's responsibility. Go defaults an
    // absent passkey switch to enabled, but a persisted value must equal 'true'.
    let flags = tx
        .query(
            "SELECT key,value IS NOT DISTINCT FROM 'true' FROM public.settings
         WHERE key IN ('passkey_enabled','backend_mode_enabled') ORDER BY key FOR SHARE",
            &[],
        )
        .await
        .map_err(database_error)?;
    for row in flags {
        let enabled: bool = row.try_get(1).map_err(database_error)?;
        match row.try_get::<_, &str>(0).map_err(database_error)? {
            "passkey_enabled" if !enabled => return Err(CeremonyError::Disabled),
            "backend_mode_enabled" if enabled && owner.role != "admin" => {
                return Err(CeremonyError::BackendMode);
            }
            _ => {}
        }
    }
    Ok(())
}

async fn locked_handle(tx: &Transaction<'_>, id: i64) -> Result<Vec<u8>, CeremonyError> {
    tx.query_opt(
        "SELECT user_handle FROM public.passkey_user_handles WHERE user_id=$1
         AND octet_length(user_handle) BETWEEN 16 AND 64 FOR SHARE",
        &[&id],
    )
    .await
    .map_err(database_error)?
    .ok_or(CeremonyError::Invalid)?
    .try_get(0)
    .map_err(|e| database_error(e).into())
}

async fn audit(tx: &Transaction<'_>, owner: &Identity, login: bool) -> Result<(), CeremonyError> {
    let (method, action, path) = if login {
        ("passkey", "auth.login", "/api/v1/auth/passkey/login/finish")
    } else {
        (
            "jwt",
            "user.passkeys.register.finish.create",
            "/api/v1/user/passkeys/register/finish",
        )
    };
    tx.execute(
        "INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code,extra)
         VALUES($1,$2,$3,$4,'POST',$5,200,'{}'::jsonb)",
        &[&owner.id,&owner.role,&method,&action,&path],
    ).await.map_err(database_error)?;
    Ok(())
}
