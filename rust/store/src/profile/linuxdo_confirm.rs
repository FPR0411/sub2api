//! Binding confirmation and shared profile edits. Only an unmodified fixture
//! issued by this process may enter the transaction. No token handling here.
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
            || !receipt.live()
            || token.len() != 48
            || browser.len() != 43
        {
            return Ok(false);
        }
        let super::Authority::Binding {
            target,
            user_version,
        } = receipt.authority
        else {
            return Ok(false);
        };
        let result = self
            .identity_write(async |tx| {
                tx.batch_execute("SET LOCAL lock_timeout='500ms'")
                    .await
                    .map_err(read_error)?;
                // Same order as issuance. The user version also rejects changes to
                // the login address, password, status or role since the callback.
                if lock_user(tx, Some(target), "").await?.map(|u|u.version) != Some(user_version) {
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
                let Some(edits) = choice.select(
                    row.try_get(0).map_err(read_error)?,
                    row.try_get(1).map_err(read_error)?,
                ) else {
                    return Ok(false);
                };
                edits.apply_identity(tx, session, target).await?;
                first_bind::apply(
                    tx,
                    target,
                    &self.server_timezone,
                    first_bind::Source::LinuxDo,
                )
                .await?;
                // Match Go: the avatar write follows the grant, still in this transaction.
                edits.apply_avatar(tx, target).await?;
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

// Only validated values from the locked pending row can become edits. A
// missing or disallowed requested field rejects the entire selection.
pub(super) struct Selected<'a> {
    name: Option<String>,
    avatar: Option<&'a str>,
}
impl LinuxDoFixtureChoice {
    pub(super) fn select<'a>(
        &self,
        name: Option<&str>,
        avatar: Option<&'a str>,
    ) -> Option<Selected<'a>> {
        // Login returns and merges both original suggestions even if they
        // were declined. Reject unsafe values before requesting session space.
        let name = name.map(str::trim).filter(|v| !v.is_empty());
        let avatar = avatar.map(str::trim).filter(|v| !v.is_empty());
        if name.is_some_and(|v| v.chars().any(char::is_control))
            || avatar.is_some_and(|v| !linuxdo_avatar_allowed(v))
        {
            return None;
        }
        // Match Go TrimSpace then []rune[:100], not bytes or graphemes.
        let name = if self.adopt_name {
            Some(name?.chars().take(100).collect())
        } else {
            None
        };
        let avatar = if self.adopt_avatar {
            Some(avatar?)
        } else {
            None
        };
        Some(Selected { name, avatar })
    }
}
impl Selected<'_> {
    pub(super) async fn apply_identity(
        &self,
        tx: &Transaction<'_>,
        session: i64,
        target: i64,
    ) -> Result<(), ProfileError> {
        bind(tx, session, target, self.name.as_deref(), self.avatar).await
    }
    pub(super) async fn apply_avatar(
        &self,
        tx: &Transaction<'_>,
        target: i64,
    ) -> Result<(), ProfileError> {
        if let Some(url) = self.avatar {
            upsert_avatar(tx, target, &StoredAvatar::remote_url(url)).await?;
        }
        Ok(())
    }
}

async fn bind(
    tx: &Transaction<'_>,
    session: i64,
    target: i64,
    name: Option<&str>,
    avatar: Option<&str>,
) -> Result<(), ProfileError> {
    let edits = metadata_edits(name, avatar);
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
    record(tx, session, target, name, avatar, &row).await
}
fn metadata_edits(name: Option<&str>, avatar: Option<&str>) -> String {
    // Overlay only fields explicitly selected from the locked provider claims.
    let mut edits = serde_json::Map::new();
    if let Some(value) = name {
        edits.insert("display_name".into(), value.into());
    }
    if let Some(url) = avatar {
        edits.insert("avatar_url".into(), url.into());
    }
    serde_json::Value::Object(edits).to_string()
}
async fn record(
    tx: &Transaction<'_>,
    session: i64,
    target: i64,
    name: Option<&str>,
    avatar: Option<&str>,
    row: &tokio_postgres::Row,
) -> Result<(), ProfileError> {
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

pub(super) enum NewIdentityOwner {
    Signup(i64),
    VerifiedExisting(i64),
    VerifiedWithTotp(i64),
}

impl Selected<'_> {
    // A choice was unlinked at issuance. Never merge even a same-user
    // identity that won a race after the last ownership check.
    pub(super) async fn insert_choice_identity(
        &self,
        tx: &Transaction<'_>,
        receipt: LinuxDoFixtureReceipt,
        owner: NewIdentityOwner,
    ) -> Result<(), ProfileError> {
        let (user, signup, second_factor) = match owner {
            NewIdentityOwner::Signup(id) => (id, true, false),
            NewIdentityOwner::VerifiedExisting(id) => (id, false, false),
            NewIdentityOwner::VerifiedWithTotp(id) => (id, false, true),
        };
        let name = self.name.as_deref();
        let edits = metadata_edits(name, self.avatar);
        let row = tx
            .query_opt(
                "INSERT INTO public.auth_identities AS i
                (user_id,provider_type,provider_key,provider_subject,metadata)
             SELECT u.id,s.provider_type,s.provider_key,s.provider_subject,
                    s.upstream_identity_claims || $3::text::jsonb
             FROM public.pending_auth_sessions s JOIN public.users u ON u.id=$2
             WHERE s.id=$1 AND s.xmin::text::bigint=$4
               AND CASE WHEN $5::boolean THEN s.target_user_id IS NULL AND u.signup_source='linuxdo'
                        ELSE (s.target_user_id IS NULL OR s.target_user_id=u.id)
                          AND u.deleted_at IS NULL AND u.status='active' AND u.totp_enabled=$6::boolean
                          AND u.email ~ '^rust-panel-[0-9]+-[0-9]+-[0-9]+@example[.]invalid$' END
               AND s.intent='login' AND s.provider_type='linuxdo' AND s.provider_key='linuxdo'
               AND s.provider_subject=s.upstream_identity_claims->>'subject'
               AND s.consumed_at IS NULL AND s.expires_at>=statement_timestamp()
               AND s.completion_code_expires_at IS NULL
               AND octet_length(s.upstream_identity_claims::text)<=65536
             ON CONFLICT (provider_type,provider_key,provider_subject) DO NOTHING
             RETURNING i.id,octet_length(i.metadata::text)<=65536",
                &[
                    &receipt.session,
                    &user,
                    &edits,
                    &receipt.session_version,
                    &signup,
                    &second_factor,
                ],
            )
            .await
            .map_err(read_error)?
            .ok_or(ProfileError::IdentityConflict)?;
        record(tx, receipt.session, user, name, self.avatar, &row).await
    }
}
