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

/// Only signed actor fields and bounded request metadata. Never a token,
/// query string, body, actual path parameter or forwarded address.
pub struct SessionAudit<'a> {
    pub user_id: i64,
    pub email: &'a str,
    pub role: &'a str,
    pub event: SessionEvent<'a>,
    pub peer: &'a str,
    pub user_agent: &'a str,
}

pub enum SessionEvent<'a> {
    Mismatch { method: &'a str, path: &'a str },
    IdentityBindingStart { status: u16 },
}

impl LocalStore {
    pub async fn record_session_audit(&self, event: SessionAudit<'_>) -> Result<(), ProfileError> {
        let (action, method, path, status) = match event.event {
            SessionEvent::Mismatch { method, path } => {
                ("auth.session_binding.mismatch", method, path, 401)
            }
            SessionEvent::IdentityBindingStart { status } => (
                "user.auth_identities.bind.start.create",
                "POST",
                "/api/v1/user/auth-identities/bind/start",
                i32::from(status),
            ),
        };
        self.identity_write(async |tx| {
            // A blocked audit table must not stall the authentication path.
            tx.batch_execute("SET LOCAL lock_timeout='150ms'")
                .await
                .map_err(read_error)?;
            tx.execute(
                "INSERT INTO public.audit_logs(actor_user_id,actor_email,actor_role,auth_method,
                     action,method,path,client_ip,user_agent,status_code)
                 VALUES($1,$2,$3,'jwt',$4,$5,$6,$7,$8,$9)",
                &[
                    &event.user_id,
                    &event.email,
                    &event.role,
                    &action,
                    &method,
                    &path,
                    &event.peer,
                    &event.user_agent,
                    &status,
                ],
            )
            .await
            .map_err(read_error)?;
            Ok(())
        })
        .await
    }
}
