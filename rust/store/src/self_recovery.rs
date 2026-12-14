//! Atomic fixture-only password replacement; no tokens or plaintext cross this boundary.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error, identity::Identity};
use tokio::time::timeout;

impl LocalStore {
    /// The caller must already have consumed proof for this precise credential
    /// snapshot. A changed address, credential, policy or owner fails closed.
    pub async fn reset_fixture_password(
        &self,
        owner: &Identity,
        replacement: &str,
    ) -> Result<bool, StoreError> {
        if owner.status != "active"
            || owner.deleted_at.is_some()
            || owner.role != "user"
            || !owner.email.starts_with("rust-panel-")
            || !owner.email.ends_with("@example.invalid")
            || replacement.len() != 60
            || !replacement.starts_with("$2")
            || replacement == owner.password_hash.expose_secret()
        {
            return Ok(false);
        }
        let _slot = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let client = lease.object.as_mut().expect("owned until drop");
        let changed = timeout(self.limits.operation_timeout, async {
            let tx = client.transaction().await.map_err(database_error)?;
            crate::registration::configure_transaction(&tx, self.limits.statement_timeout).await?;
            // Recheck gates after the password worker. Serialize against ordinary
            // settings updates; never authorize from a partially enabled policy.
            let policy = tx.query(
                "SELECT key,value='true' FROM public.settings
                 WHERE key IN ('email_verify_enabled','password_reset_enabled','backend_mode_enabled')
                 ORDER BY key FOR SHARE", &[]
            ).await.map_err(database_error)?;
            let mut enabled = 0;
            for row in policy {
                let name: &str = row.try_get(0).map_err(database_error)?;
                let on: bool = row.try_get(1).map_err(database_error)?;
                if name == "backend_mode_enabled" && on {
                    tx.rollback().await.map_err(database_error)?;
                    return Ok(false);
                }
                if on { enabled += 1; }
            }
            if enabled != 2 {
                tx.rollback().await.map_err(database_error)?;
                return Ok(false);
            }
            // PostgreSQL rechecks the predicate after a conflicting row lock.
            // Keep password replacement and revocation in one commit. Password
            // fingerprints invalidate JWTs even if the HTTP client disconnects.
            let changed = tx.execute(
                "UPDATE public.users SET password_hash=$4,updated_at=statement_timestamp()
                 WHERE id=$1 AND email=$2 AND password_hash=$3 AND status='active'
                   AND role='user' AND deleted_at IS NULL
                   AND current_database()='sub2api_rust_panel_test' AND current_user='postgres'
                   AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
                   AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations)=306
                   AND NOT EXISTS (SELECT 1 FROM public.users other WHERE other.id<>$1
                        AND lower(trim(other.email))=$2 AND other.deleted_at IS NULL)
                   AND email ~ '^rust-panel-[0-9]+-[0-9]+-[0-9]+@example[.]invalid$'",
                &[&owner.id, &owner.email, &owner.password_hash.expose_secret(), &replacement],
            ).await.map_err(database_error)?;
            if changed != 1 {
                tx.rollback().await.map_err(database_error)?;
                return Ok(false);
            }
            tx.execute(
                "UPDATE public.mcp_oauth_grants SET revoked_at=statement_timestamp()
                 WHERE user_id=$1 AND revoked_at IS NULL", &[&owner.id],
            ).await.map_err(database_error)?;
            tx.commit().await.map_err(|_| StoreError::CommitOutcomeUnknown)?;
            Ok::<_, StoreError>(true)
        }).await.map_err(|_| StoreError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(changed)
    }
}
