//! Lock only an unlinked, issuing choice. The public check is a dry run;
//! these internal verdicts cannot authorize work in another transaction.
use super::super::{
    LinuxDoFixtureChoice, confirm::NewIdentityOwner, lock_user, login_complete::policy,
};
use super::{Authority, LinuxDoFixtureReceipt, ProfileError, inspect, read_error};
use crate::{
    LocalStore,
    identity::{Identity, read_identity_row},
    profile::{PendingExchange, first_bind},
};
use deadpool_postgres::Transaction;

pub(super) enum Guard {
    Checked {
        display_name: String,
        avatar: String,
    },
    AdminOnly,
    SecondFactor,
}

pub(super) async fn lock(
    tx: &Transaction<'_>,
    receipt: LinuxDoFixtureReceipt,
    token: &str,
    browser: &str,
    verified: &Identity,
) -> Result<Guard, ProfileError> {
    let Authority::Choice(stamp) = receipt.authority else {
        return Err(ProfileError::CredentialsChanged);
    };
    if std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1")
        || !receipt.live()
        || token.len() != 48
        || browser.len() != 43
        || token.contains('\0')
        || browser.contains('\0')
        || verified.status != "active"
        || !receipt.permits_choice_user(verified.id)
    {
        return Err(ProfileError::CredentialsChanged);
    }
    tx.batch_execute("SET LOCAL lock_timeout='500ms'")
        .await
        .map_err(read_error)?;
    // The same choice may concurrently enter select_linuxdo_fixture_account.
    // Take pending before user as selection does, never the reverse. Signed
    // current-user bindings and already-linked login use disjoint receipts.
    let target = stamp.candidate.map(|(id, _)| id);
    let resolved = if target.is_some() {
        verified.email.as_str()
    } else {
        ""
    };
    tx.query_opt(
        "SELECT id FROM public.pending_auth_sessions
        WHERE id=$1 AND session_token=$2 AND browser_session_key=$3 AND xmin::text::bigint=$4
          AND target_user_id IS NOT DISTINCT FROM $5::bigint AND resolved_email=$6
          AND intent='login' AND provider_key='linuxdo' AND provider_type='linuxdo'
          AND consumed_at IS NULL AND registration_password_hash='' AND completion_code_hash=''
          AND completion_code_expires_at IS NULL AND email_verified_at IS NULL
          AND password_verified_at IS NULL AND totp_verified_at IS NULL
          AND current_database()='sub2api_rust_panel_test' AND current_user='postgres'
          AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
          AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations)=306
        FOR UPDATE",
        &[
            &receipt.session,
            &token,
            &browser,
            &receipt.session_version,
            &target,
            &resolved,
        ],
    )
    .await
    .map_err(read_error)?
    .ok_or(ProfileError::CredentialsChanged)?;
    let owner = lock_user(tx, Some(verified.id), "")
        .await?
        .ok_or(ProfileError::CredentialsChanged)?;
    if owner.email != verified.email || stamp.candidate.is_some_and(|(_, v)| owner.version != v) {
        return Err(ProfileError::CredentialsChanged);
    }
    let user = read_identity_row(tx, owner.id).await?;
    if user.password_hash.expose_secret() != verified.password_hash.expose_secret()
        || user.role != verified.role
        || user.totp_enabled != verified.totp_enabled
        || !matches!(user.role.as_str(), "admin" | "user")
    {
        return Err(ProfileError::CredentialsChanged);
    }
    let (admin_only, _binding) = policy(tx).await?;
    // READ COMMITTED: statements started before a wait can miss a competing
    // owner or normalized duplicate. Check both again after the last row wait.
    if tx
        .query_opt(
            "SELECT 1 FROM public.users WHERE deleted_at IS NULL
        AND lower(trim(email))=$1 AND id<>$2 LIMIT 1",
            &[&user.email, &owner.id],
        )
        .await
        .map_err(read_error)?
        .is_some()
    {
        return Err(ProfileError::AmbiguousEmail);
    }
    let (display_name, avatar) = match inspect(tx, receipt, stamp, token, browser)
        .await
        .map_err(|_| ProfileError::DataLimit)?
    {
        PendingExchange::AccountChoice {
            display_name,
            avatar,
            ..
        } => (display_name, avatar),
        PendingExchange::Unavailable => return Err(ProfileError::DataLimit),
        _ => return Err(ProfileError::CredentialsChanged),
    };
    if admin_only && user.role != "admin" {
        return Ok(Guard::AdminOnly);
    }
    // Never fall through to a one-factor path for an enrolled account.
    if user.totp_enabled {
        return Ok(Guard::SecondFactor);
    }
    Ok(Guard::Checked {
        display_name,
        avatar,
    })
}

pub(super) async fn stage(
    tx: &Transaction<'_>,
    receipt: LinuxDoFixtureReceipt,
    token: &str,
    browser: &str,
    verified: &Identity,
    choice: LinuxDoFixtureChoice,
    timezone: &str,
) -> Result<Guard, ProfileError> {
    let result = lock(tx, receipt, token, browser, verified).await?;
    if let Guard::Checked {
        display_name,
        avatar,
    } = &result
    {
        let edits = choice
            .select(Some(display_name), Some(avatar))
            .ok_or(ProfileError::Missing)?;
        edits
            .insert_choice_identity(tx, receipt, NewIdentityOwner::VerifiedExisting(verified.id))
            .await?;
        // Match applyPendingOAuthBindingTx: claim and apply defaults after
        // the decision, before the avatar. A failed term aborts the unit.
        let grants =
            first_bind::apply_with_snapshot(tx, verified.id, timezone, first_bind::Source::LinuxDo)
                .await?;
        edits.apply_avatar(tx, verified.id).await?;
        grants.recheck(tx).await?;
        ensure_staged(tx, receipt, verified).await?;
    }
    Ok(result)
}

// The earlier choice lookup now MUST fail: the transaction owns the new
// identity and user xmin may have advanced. Check the actual link instead.
pub(super) async fn ensure_staged(
    tx: &Transaction<'_>,
    receipt: LinuxDoFixtureReceipt,
    verified: &Identity,
) -> Result<(), ProfileError> {
    let Authority::Choice(stamp) = receipt.authority else {
        return Err(ProfileError::CredentialsChanged);
    };
    let target = stamp.candidate.map(|(id, _)| id);
    let row = tx
        .query_opt(
            include_str!("linuxdo_bind_staged.sql"),
            &[
                &receipt.session,
                &receipt.session_version,
                &verified.id,
                &verified.email,
                &target,
                &stamp.verify,
                &stamp.force,
            ],
        )
        .await
        .map_err(read_error)?
        .ok_or(ProfileError::CredentialsChanged)?;
    if !receipt.live() {
        return Err(ProfileError::CredentialsChanged);
    }
    if row.try_get::<_, bool>(0).map_err(read_error)? {
        return Err(ProfileError::AmbiguousEmail);
    }
    Ok(())
}

impl LocalStore {
    /// Disposable fixture rehearsal only. Success rolls back the savepoint;
    /// errors roll back the entire transaction via identity_write. PostgreSQL
    /// sequence increments are not transactional. No reusable grant escapes.
    pub async fn preview_linuxdo_fixture_bind_login(
        &self,
        receipt: LinuxDoFixtureReceipt,
        token: &str,
        browser: &str,
        verified: &Identity,
        choice: LinuxDoFixtureChoice,
    ) -> Result<PendingExchange, ProfileError> {
        self.identity_write(async move |tx| {
            tx.batch_execute("SAVEPOINT bind_preview")
                .await
                .map_err(read_error)?;
            let result = stage(
                tx,
                receipt,
                token,
                browser,
                verified,
                choice,
                &self.server_timezone,
            )
            .await?;
            tx.batch_execute("ROLLBACK TO SAVEPOINT bind_preview; RELEASE SAVEPOINT bind_preview")
                .await
                .map_err(read_error)?;
            Ok(match result {
                Guard::AdminOnly => PendingExchange::LoginAdminOnly,
                Guard::SecondFactor | Guard::Checked { .. } => PendingExchange::Unsupported,
            })
        })
        .await
    }
}
