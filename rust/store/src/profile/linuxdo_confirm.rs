//! Bind with optional name and URL adoption. Only an unmodified fixture
//! issued by this process may enter this transaction. No login or tokens.
use super::{
    LinuxDoFixtureChoice, LinuxDoFixtureReceipt, LocalStore, ProfileError, linuxdo_avatar_allowed,
    lock_user, read_error,
};
use crate::profile::{StoredAvatar, first_bind, pending_logout, upsert_avatar};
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
        choice: LinuxDoFixtureChoice,
    ) -> Result<bool, ProfileError> {
        if std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1")
            || receipt.login_identity.is_some()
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
                if lock_user(tx, Some(target), "").await?.map(|u|u.version) != Some(receipt.user_version) {
                    return Ok(false);
                }
                let session = receipt.session;
                let row = tx
                    .query_opt(
                        "SELECT CASE WHEN $6::boolean AND
                                   octet_length(upstream_identity_claims->>'suggested_display_name') <= 512
                                THEN upstream_identity_claims->>'suggested_display_name' END,
                                CASE WHEN $7::boolean AND
                                   octet_length(upstream_identity_claims->>'suggested_avatar_url') <= 2048
                                THEN upstream_identity_claims->>'suggested_avatar_url' END
                           FROM public.pending_auth_sessions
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
                            &choice.adopt_name,
                            &choice.adopt_avatar,
                        ],
                    )
                    .await
                    .map_err(read_error)?;
                let Some(row) = row else {
                    return Ok(false);
                };
                // Never accept a name from the request or the earlier HTTP snapshot.
                let name = if choice.adopt_name {
                    let raw: Option<&str> = row.try_get(0).map_err(read_error)?;
                    let Some(value) = raw.and_then(adopted_name) else {
                        return Ok(false);
                    };
                    Some(value)
                } else {
                    None
                };
                // Applying a missing or disallowed URL must never delete the old
                // avatar. Recheck the locked value with the same rule as the prompt.
                let avatar = if choice.adopt_avatar {
                    let raw: Option<&str> = row.try_get(1).map_err(read_error)?;
                    let Some(url) = raw.map(str::trim).filter(|v| linuxdo_avatar_allowed(v)) else {
                        return Ok(false);
                    };
                    Some(url)
                } else {
                    None
                };
                bind(tx, session, target, name.as_deref(), avatar).await?;
                first_bind::apply(
                    tx,
                    target,
                    &self.server_timezone,
                    first_bind::Source::LinuxDo,
                )
                .await?;
                if let Some(url) = avatar {
                    // Match Go: the avatar write follows the grant, still in this transaction.
                    upsert_avatar(tx, target, &StoredAvatar::remote_url(url)).await?;
                }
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

// Match Go TrimSpace then []rune[:100], not bytes or graphemes. Do not
// normalize a control character away merely because it follows the cutoff.
fn adopted_name(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.chars().take(100).collect())
}

pub(super) async fn bind(
    tx: &Transaction<'_>,
    session: i64,
    target: i64,
    name: Option<&str>,
    avatar: Option<&str>,
) -> Result<(), ProfileError> {
    // Overlay only fields explicitly selected from the locked provider claims.
    let mut edits = serde_json::Map::new();
    if let Some(value) = name {
        edits.insert("display_name".into(), value.into());
    }
    if let Some(url) = avatar {
        edits.insert("avatar_url".into(), url.into());
    }
    let edits = serde_json::Value::Object(edits).to_string();
    // The provider triple is unique. Resolve concurrent claims through that
    // index; never transfer a foreign identity (including a soft-deleted owner).
    let row = tx
        .query_opt(
            "INSERT INTO public.auth_identities AS i
                (user_id,provider_type,provider_key,provider_subject,metadata)
             SELECT target_user_id,provider_type,provider_key,provider_subject,
                    upstream_identity_claims || $3::text::jsonb
               FROM public.pending_auth_sessions WHERE id=$1 AND target_user_id=$2
                AND octet_length(upstream_identity_claims::text)<=65536
             ON CONFLICT (provider_type,provider_key,provider_subject) DO UPDATE
                SET metadata=i.metadata || excluded.metadata,updated_at=statement_timestamp()
              WHERE i.user_id=excluded.user_id AND jsonb_typeof(i.metadata)='object'
                AND octet_length((i.metadata || excluded.metadata)::text)<=65536
             RETURNING i.id,octet_length(i.metadata::text)<=65536",
            &[&session, &target, &edits],
        )
        .await
        .map_err(read_error)?
        .ok_or(ProfileError::IdentityConflict)?;
    let identity: i64 = row.try_get(0).map_err(read_error)?;
    // The selected fields can put even a fresh identity over the cap.
    if !row.try_get::<_, bool>(1).map_err(read_error)? {
        return Err(ProfileError::DataLimit);
    }
    if let Some(display_name) = name {
        let changed = tx
            .execute(
                "UPDATE public.users SET username=$2,updated_at=statement_timestamp() WHERE id=$1",
                &[&target, &display_name],
            )
            .await
            .map_err(read_error)?;
        if changed != 1 {
            return Err(ProfileError::Missing);
        }
    }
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
             SELECT $1::bigint,$2::bigint,$3::boolean,$4::boolean WHERE NOT EXISTS
               (SELECT 1 FROM public.identity_adoption_decisions WHERE identity_id=$2)
             ON CONFLICT (pending_auth_session_id) DO NOTHING",
            &[&session, &identity, &name.is_some(), &avatar.is_some()],
        )
        .await
        .map_err(read_error)?;
    if inserted != 1 {
        return Err(ProfileError::IdentityConflict);
    }
    Ok(())
}
