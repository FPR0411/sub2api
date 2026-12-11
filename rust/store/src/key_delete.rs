//! Atomic tombstone and successful self-service revocation audit. The existing
//! PostgreSQL trigger enqueues the SHA-256 cache invalidation within this write.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum KeyDeleteError {
    #[error("API key not found")]
    Missing,
    #[error("API key deletion outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    pub async fn delete_owned_key(&self, owner_id: i64, key_id: i64) -> Result<(), KeyDeleteError> {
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
        let deleted = tokio::time::timeout(
            self.limits.operation_timeout,
            delete(
                lease.object.as_mut().expect("owned until drop"),
                owner_id,
                key_id,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| KeyDeleteError::OutcomeUnknown)??;
        lease.clean = true;
        if deleted {
            Ok(())
        } else {
            Err(KeyDeleteError::Missing)
        }
    }
}

async fn delete(
    client: &mut deadpool_postgres::Object,
    owner_id: i64,
    key_id: i64,
    timeout: Duration,
) -> Result<bool, KeyDeleteError> {
    let tx = client.transaction().await.map_err(database_error)?;
    tx.batch_execute(&format!(
        "SET LOCAL search_path=pg_catalog, public; SET LOCAL statement_timeout={};",
        timeout.as_millis()
    ))
    .await
    .map_err(database_error)?;
    // Never transfer the old credential to the application, and never include
    // credentials, request bodies, or request headers in this minimal audit.
    let wrote = tx.execute(r#"
        WITH revoked AS (
            UPDATE public.api_keys k
            SET key = format('__deleted__%s__%s', k.id, gen_random_uuid()),
                deleted_at = now(), updated_at = now()
            FROM public.users u
            WHERE k.id=$2 AND k.user_id=$1 AND k.deleted_at IS NULL
              AND u.id=k.user_id AND u.status='active' AND u.deleted_at IS NULL
            RETURNING k.id, k.user_id, u.role
        )
        INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code,extra)
        SELECT user_id,role,'jwt','keys.delete','DELETE','/api/v1/keys/:id',200,
               jsonb_build_object('params',jsonb_build_object('id',id::text))
        FROM revoked
    "#, &[&owner_id,&key_id]).await.map_err(database_error)?;
    tx.commit()
        .await
        .map_err(|_| KeyDeleteError::OutcomeUnknown)?;
    Ok(wrote == 1)
}
