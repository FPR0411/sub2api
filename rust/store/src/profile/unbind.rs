//! Third-party identity removal is serialized on the same owner row as MCP grants.
use super::{
    Identity, LocalStore, MAX_PROFILE_IDENTITIES, ProfileError, ProfileExtras,
    email_identity_subject, insert_user_audit, normalize_email, read_error, read_identity_row,
    read_profile_extras,
};
use deadpool_postgres::Transaction;

const THIRD_PARTIES: [&str; 4] = ["linuxdo", "oidc", "wechat", "dingtalk"];

impl ProfileExtras {
    /// Shared by the Vue projection and the authorization check under lock.
    /// A display email on a third-party signup is not proof of password login.
    pub fn can_unbind(&self, user: &Identity, provider: &str) -> bool {
        let bound = |name: &str| {
            self.identities
                .iter()
                .any(|i| i.provider_type.trim().to_lowercase() == name)
        };
        if !THIRD_PARTIES.contains(&provider) || !bound(provider) {
            return false;
        }
        if THIRD_PARTIES.iter().any(|&p| p != provider && bound(p)) {
            return true;
        }
        if email_identity_subject(&user.email).is_none() {
            return false;
        }
        matches!(normalize_email(&user.signup_source).as_str(), "" | "email")
            || self.identities.iter().any(|i| {
                if !i.provider_type.trim().eq_ignore_ascii_case("email") {
                    return false;
                }
                let Ok(metadata) = serde_json::from_str::<serde_json::Value>(&i.metadata_json)
                else {
                    return false;
                };
                matches!(
                    metadata
                        .get("source")
                        .and_then(|v| v.as_str())
                        .map(str::trim),
                    Some(
                        "auth_service_email_bind"
                            | "auth_service_login_backfill"
                            | "auth_service_dual_write"
                    )
                )
            })
    }
}

pub struct UnbindResult {
    pub user: Identity,
    pub extras: ProfileExtras,
    pub removed: bool,
}

impl LocalStore {
    pub async fn unbind_identity(
        &self,
        user: &Identity,
        provider: &str,
    ) -> Result<UnbindResult, ProfileError> {
        let provider = provider.trim().to_lowercase();
        if !THIRD_PARTIES.contains(&provider.as_str()) {
            return Err(ProfileError::InvalidProvider);
        }
        self.identity_write(async |tx| remove(tx, user, &provider).await)
            .await
    }
}

async fn remove(
    tx: &Transaction<'_>,
    authenticated: &Identity,
    provider: &str,
) -> Result<UnbindResult, ProfileError> {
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
    // Read only AFTER acquiring the owner lock. FK checks block new children;
    // lock existing rows too so size checks and content reads stay consistent.
    let sentinel = (MAX_PROFILE_IDENTITIES + 1) as i64;
    let rows = tx
        .query(
            "SELECT id FROM public.auth_identities WHERE user_id=$1
         ORDER BY id LIMIT $2 FOR UPDATE",
            &[&id, &sentinel],
        )
        .await
        .map_err(read_error)?;
    if rows.len() > MAX_PROFILE_IDENTITIES {
        return Err(ProfileError::DataLimit);
    }
    tx.query_opt(
        "SELECT id FROM public.user_avatars WHERE user_id=$1 FOR UPDATE",
        &[&id],
    )
    .await
    .map_err(read_error)?;
    let user = read_identity_row(tx, id).await?;
    let mut extras = read_profile_extras(tx, id).await?;
    let count = extras
        .identities
        .iter()
        .filter(|record| record.provider_type == provider)
        .count();
    if count != 0 {
        if !extras.can_unbind(&user, provider) {
            return Err(ProfileError::LastSignInMethod);
        }
        // Migration 108 preserves adoption decisions (SET NULL) and removes
        // linked channels (CASCADE). Explicitly update the decision timestamp.
        tx.execute(
            "UPDATE public.identity_adoption_decisions d
             SET identity_id=NULL, updated_at=statement_timestamp()
             FROM public.auth_identities i
             WHERE i.user_id=$1 AND i.provider_type=$2 AND d.identity_id=i.id",
            &[&id, &provider],
        )
        .await
        .map_err(read_error)?;
        let deleted = tx
            .execute(
                "DELETE FROM public.auth_identities WHERE user_id=$1 AND provider_type=$2",
                &[&id, &provider],
            )
            .await
            .map_err(read_error)?;
        if deleted != count as u64 {
            return Err(ProfileError::CredentialsChanged);
        }
        // All current grants, including admin scope. Do not erase credential
        // digests or rewrite earlier revocation timestamps.
        tx.execute(
            "UPDATE public.mcp_oauth_grants SET revoked_at=statement_timestamp()
             WHERE user_id=$1 AND revoked_at IS NULL",
            &[&id],
        )
        .await
        .map_err(read_error)?;
        extras
            .identities
            .retain(|record| record.provider_type != provider);
    }
    insert_user_audit(
        tx,
        id,
        &user.role,
        "user.account_bindings.delete",
        "DELETE",
        "/api/v1/user/account-bindings/:provider",
    )
    .await?;
    Ok(UnbindResult {
        user,
        extras,
        removed: count != 0,
    })
}
