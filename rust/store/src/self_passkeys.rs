//! Self-service management only. Never transfer credential material or user handles
//! to the panel, and never persist request bodies in the audit trail.
use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error, identity::Identity,
    registration::configure_transaction,
};
use tokio::time::timeout;

const MAX_PASSKEYS: usize = 1024;

pub struct PasskeySummary {
    pub id: i64,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub backup: bool,
}

pub enum PasskeyChange<'a> {
    Rename(&'a str),
    Delete,
}

#[derive(Debug, thiserror::Error)]
pub enum PasskeyError {
    #[error("passkey not found")]
    Missing,
    #[error("passkey account changed")]
    StaleIdentity,
    #[error("passkey list exceeds resource limit")]
    DataLimit,
    #[error("passkey operation did not complete in time")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    async fn passkey_lease(
        &self,
    ) -> Result<(tokio::sync::SemaphorePermit<'_>, QuarantinedClient), StoreError> {
        let permit = self.admission.try_acquire().map_err(|_| StoreError::Busy)?;
        let object = timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        Ok((
            permit,
            QuarantinedClient {
                object: Some(object),
                clean: false,
            },
        ))
    }

    pub async fn owned_passkeys(&self, user_id: i64) -> Result<Vec<PasskeySummary>, PasskeyError> {
        let (_permit, mut lease) = self.passkey_lease().await?;
        let rows = timeout(self.limits.operation_timeout, async {
            let tx = lease.object.as_mut().expect("owned until drop")
                .build_transaction().read_only(true).start().await.map_err(database_error)?;
            configure_transaction(&tx, self.limits.statement_timeout).await?;
            let sentinel = (MAX_PASSKEYS + 1) as i64;
            // Mirror ListByUserID's handle join and stable order. Project only
            // Flags.BackupState, not eligibility, public keys or attestation.
            let rows = tx.query(
                r#"SELECT c.id, c.name,
                    rtrim(rtrim(to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),'0'),'.') || 'Z',
                    rtrim(rtrim(to_char(c.last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),'0'),'.') || 'Z',
                    CASE WHEN c.credential_data #> '{flags,backupState}' = 'true'::jsonb THEN true
                         WHEN c.credential_data #> '{flags,backupState}' IS NULL OR
                              c.credential_data #> '{flags,backupState}' IN ('false'::jsonb,'null'::jsonb) THEN false END
                   FROM public.passkey_credentials c
                   JOIN public.passkey_user_handles h ON h.user_id = c.user_id
                   WHERE c.user_id = $1 ORDER BY c.created_at DESC, c.id DESC LIMIT $2"#,
                &[&user_id, &sentinel],
            ).await.map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            Ok::<_, StoreError>(rows)
        }).await.map_err(|_| PasskeyError::Timeout)??;
        lease.clean = true;
        if rows.len() > MAX_PASSKEYS {
            return Err(PasskeyError::DataLimit);
        }
        rows.into_iter()
            .map(|row| {
                Ok(PasskeySummary {
                    id: row.try_get(0).map_err(database_error)?,
                    name: row.try_get(1).map_err(database_error)?,
                    created_at: row.try_get(2).map_err(database_error)?,
                    last_used_at: row.try_get(3).map_err(database_error)?,
                    backup: row.try_get(4).map_err(database_error)?,
                })
            })
            .collect()
    }

    /// The panel verifies the password for deletion before borrowing a connection.
    /// Lock and recheck that exact authenticated identity before either mutation.
    pub async fn change_owned_passkey(
        &self,
        owner: &Identity,
        id: i64,
        change: PasskeyChange<'_>,
    ) -> Result<(), PasskeyError> {
        let (_permit, mut lease) = self.passkey_lease().await?;
        let changed = timeout(self.limits.operation_timeout, async {
            let tx = lease.object.as_mut().expect("owned until drop")
                .transaction().await.map_err(database_error)?;
            configure_transaction(&tx, self.limits.statement_timeout).await?;
            let current = tx.query_opt(
                "SELECT 1 FROM public.users WHERE id=$1 AND email=$2 AND password_hash=$3
                 AND role=$4 AND status='active' AND deleted_at IS NULL FOR UPDATE",
                &[&owner.id, &owner.email, &owner.password_hash.expose_secret(), &owner.role],
            ).await.map_err(database_error)?;
            if current.is_none() {
                tx.rollback().await.map_err(database_error)?;
                return Ok::<_, StoreError>(Err(PasskeyError::StaleIdentity));
            }
            let (count, action, method) = match change {
                PasskeyChange::Rename(name) => {
                    let count = tx.execute(
                        "UPDATE public.passkey_credentials SET name=$3,updated_at=now() WHERE user_id=$1 AND id=$2",
                        &[&owner.id, &id, &name],
                    ).await.map_err(database_error)?;
                    (count, "user.passkeys.update", "PATCH")
                }
                PasskeyChange::Delete => {
                    let count = tx.execute(
                        "DELETE FROM public.passkey_credentials WHERE user_id=$1 AND id=$2",
                        &[&owner.id, &id],
                    ).await.map_err(database_error)?;
                    (count, "user.passkeys.delete", "DELETE")
                }
            };
            if count != 1 {
                tx.rollback().await.map_err(database_error)?;
                return Ok(Err(PasskeyError::Missing));
            }
            tx.execute(
                "INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code,extra)
                 VALUES($1,$2,'jwt',$3,$4,'/api/v1/user/passkeys/:id',200,
                        jsonb_build_object('params',jsonb_build_object('id',$5::bigint::text)))",
                &[&owner.id, &owner.role, &action, &method, &id],
            ).await.map_err(database_error)?;
            tx.commit().await.map_err(|_| StoreError::CommitOutcomeUnknown)?;
            Ok(Ok(()))
        }).await.map_err(|_| PasskeyError::Timeout)??;
        lease.clean = true;
        changed
    }
}
