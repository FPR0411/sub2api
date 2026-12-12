//! Durable half of session revocation. Local refreshes live in the server.
use super::{Identity, LocalStore, ProfileError, read_error};
use deadpool_postgres::Transaction;

impl LocalStore {
    pub async fn revoke_user_grants(&self, authenticated: &Identity) -> Result<(), ProfileError> {
        self.identity_write(async |tx| {
            lock_owner(tx, authenticated).await?;
            revoke_grants(tx, authenticated.id).await
        })
        .await
    }
}

// Match the owner lock used by Go when creating a new MCP authorization.
// Do not write the user row or pretend that it has a token_version column.
pub(super) async fn lock_owner(
    tx: &Transaction<'_>,
    authenticated: &Identity,
) -> Result<(), ProfileError> {
    let id = authenticated.id;
    tx.query_opt(
        "SELECT id FROM public.users WHERE id=$1 AND email=$2 AND password_hash=$3
         AND status='active' AND deleted_at IS NULL FOR UPDATE",
        &[
            &id,
            &authenticated.email,
            &authenticated.password_hash.expose_secret(),
        ],
    )
    .await
    .map_err(read_error)?
    .ok_or(ProfileError::CredentialsChanged)?;
    Ok(())
}

pub(super) async fn revoke_grants(tx: &Transaction<'_>, id: i64) -> Result<(), ProfileError> {
    // All current grants, including admin scope. Do not erase credential
    // digests or rewrite earlier revocation timestamps.
    tx.execute(
        "UPDATE public.mcp_oauth_grants SET revoked_at=statement_timestamp()
         WHERE user_id=$1 AND revoked_at IS NULL",
        &[&id],
    )
    .await
    .map_err(read_error)?;
    Ok(())
}
