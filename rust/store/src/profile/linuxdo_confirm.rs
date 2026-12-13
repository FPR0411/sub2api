//! Decline both profile edits, not the identity. Only an unmodified fixture
//! issued by this process may enter this transaction. No login or tokens.
use super::{LinuxDoFixtureReceipt, LocalStore, ProfileError, lock_target, read_error};
use crate::profile::{first_bind, pending_logout};
use deadpool_postgres::Transaction;
use std::time::Duration;

impl LinuxDoFixtureReceipt {
    pub fn live(&self) -> bool {
        self.issued.elapsed() < Duration::from_secs(600)
    }
}

impl LocalStore {
    /// True only after COMMIT. False means the caller must inspect current
    /// session status again, not use a prior suggestion as a success response.
    pub async fn confirm_linuxdo_fixture(
        &self,
        receipt: LinuxDoFixtureReceipt,
        token: &str,
        browser: &str,
    ) -> Result<bool, ProfileError> {
        if std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1")
            || !receipt.live()
            || token.len() != 48
            || browser.len() != 43
        {
            return Ok(false);
        }
        let result = self
            .identity_write(async |tx| {
                tx.batch_execute("SET LOCAL lock_timeout='500ms'")
                    .await
                    .map_err(read_error)?;
                // Same order as issuance. The user version also rejects changes to
                // the login address, password, status or role since the callback.
                let target = receipt.target;
                if lock_target(tx, target).await? != Some(receipt.user_version) {
                    return Ok(false);
                }
                let session = receipt.session;
                let row = tx
                    .query_opt(
                        "SELECT 1 FROM public.pending_auth_sessions
                         WHERE id=$1 AND session_token=$2 AND browser_session_key=$3 AND target_user_id=$4
                           AND xmin::text::bigint=$5 AND intent='bind_current_user'
                           AND provider_key='linuxdo' AND provider_type='linuxdo'
                           AND consumed_at IS NULL AND expires_at>=statement_timestamp()
                           AND registration_password_hash='' AND completion_code_hash=''
                           AND completion_code_expires_at IS NULL AND email_verified_at IS NULL
                           AND password_verified_at IS NULL AND totp_verified_at IS NULL
                         FOR UPDATE",
                        &[
                            &session,
                            &token,
                            &browser,
                            &target,
                            &receipt.session_version,
                        ],
                    )
                    .await
                    .map_err(read_error)?;
                if row.is_none() {
                    return Ok(false);
                }
                bind(tx, session, target).await?;
                first_bind::apply(
                    tx,
                    target,
                    &self.server_timezone,
                    first_bind::Source::LinuxDo,
                )
                .await?;
                if !receipt.live() || !pending_logout::consume_locked(tx, session).await? {
                    // An Ok(false) here would commit the preceding writes.
                    return Err(ProfileError::CredentialsChanged);
                }
                Ok(true)
            })
            .await;
        match result {
            Err(ProfileError::CredentialsChanged) => Ok(false),
            other => other,
        }
    }
}

async fn bind(tx: &Transaction<'_>, session: i64, target: i64) -> Result<(), ProfileError> {
    // The provider triple is unique. Resolve concurrent claims through that
    // index; never transfer a foreign identity (including a soft-deleted owner).
    let row = tx
        .query_opt(
            "INSERT INTO public.auth_identities AS i
                (user_id,provider_type,provider_key,provider_subject,metadata)
             SELECT target_user_id,provider_type,provider_key,provider_subject,upstream_identity_claims
               FROM public.pending_auth_sessions WHERE id=$1 AND target_user_id=$2
                AND octet_length(upstream_identity_claims::text)<=65536
             ON CONFLICT (provider_type,provider_key,provider_subject) DO UPDATE
                SET metadata=i.metadata || excluded.metadata,updated_at=statement_timestamp()
              WHERE i.user_id=excluded.user_id AND jsonb_typeof(i.metadata)='object'
                AND octet_length((i.metadata || excluded.metadata)::text)<=65536
             RETURNING i.id",
            &[&session, &target],
        )
        .await
        .map_err(read_error)?
        .ok_or(ProfileError::IdentityConflict)?;
    let identity: i64 = row.try_get(0).map_err(read_error)?;
    // Only supersede decisions belonging to this same synthetic target.
    tx.execute(
        "UPDATE public.identity_adoption_decisions d SET identity_id=NULL,updated_at=statement_timestamp()
           FROM public.pending_auth_sessions s WHERE s.id=d.pending_auth_session_id
            AND s.target_user_id=$1 AND d.identity_id=$2 AND s.id<>$3",
        &[&target, &identity, &session],
    ).await.map_err(read_error)?;
    let inserted = tx
        .execute(
            "INSERT INTO public.identity_adoption_decisions
               (pending_auth_session_id,identity_id,adopt_display_name,adopt_avatar)
             SELECT $1::bigint,$2::bigint,false,false WHERE NOT EXISTS
               (SELECT 1 FROM public.identity_adoption_decisions WHERE identity_id=$2)
             ON CONFLICT (pending_auth_session_id) DO NOTHING",
            &[&session, &identity],
        )
        .await
        .map_err(read_error)?;
    if inserted != 1 {
        return Err(ProfileError::IdentityConflict);
    }
    Ok(())
}
