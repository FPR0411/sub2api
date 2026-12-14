//! The preview and the isolated completion both lock the original choice.
//! Neither can reuse a verdict from an earlier transaction.
use super::super::{
    LinuxDoFixtureChoice, confirm::NewIdentityOwner, lock_user, login_complete::policy,
};
use super::{Authority, LinuxDoFixtureReceipt, ProfileError, inspect, read_error};
use crate::{
    LocalStore, StoreError,
    identity::{Identity, read_identity_row},
    profile::{LinuxDoFixtureBindLogin, PendingExchange, first_bind, pending_logout},
};
use deadpool_postgres::Transaction;

pub(super) enum Guard {
    Checked {
        display_name: String,
        avatar: String,
        binding: bool,
    },
    AdminOnly,
    SecondFactor,
}

#[cfg(test)]
pub(super) async fn lock(
    tx: &Transaction<'_>,
    receipt: LinuxDoFixtureReceipt,
    token: &str,
    browser: &str,
    verified: &Identity,
) -> Result<Guard, ProfileError> {
    lock_for(tx, receipt, token, browser, verified, false).await
}

async fn lock_for(
    tx: &Transaction<'_>,
    receipt: LinuxDoFixtureReceipt,
    token: &str,
    browser: &str,
    verified: &Identity,
    second_factor: bool,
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
    let (admin_only, binding) = policy(tx).await?;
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
    if user.totp_enabled && !second_factor {
        return Ok(Guard::SecondFactor);
    }
    if second_factor {
        let secret = verified
            .totp_secret_encrypted
            .as_ref()
            .ok_or(ProfileError::CredentialsChanged)?;
        if !user.totp_enabled || user.totp_secret_encrypted.as_ref().is_none_or(|s|s.expose_secret()!=secret.expose_secret())
            || tx.query_opt("SELECT 1 FROM public.settings WHERE key='totp_enabled' AND value='true' FOR SHARE",&[]).await.map_err(read_error)?.is_none() {
            return Err(ProfileError::CredentialsChanged);
        }
    }
    Ok(Guard::Checked {
        binding,
        display_name,
        avatar,
    })
}

pub(super) enum Staged {
    Checked {
        binding: bool,
        grants: first_bind::GrantSnapshot,
    },
    AdminOnly,
    SecondFactor,
}

impl Staged {
    pub(super) async fn recheck(
        &self,
        tx: &Transaction<'_>,
        receipt: LinuxDoFixtureReceipt,
        verified: &Identity,
    ) -> Result<(), ProfileError> {
        if let Self::Checked { grants, .. } = self {
            grants.recheck(tx).await?;
            ensure_staged(tx, receipt, verified).await?;
        }
        Ok(())
    }
}

pub(super) async fn stage(
    tx: &Transaction<'_>,
    input: LinuxDoFixtureBindLogin<'_>,
    timezone: &str,
) -> Result<Staged, ProfileError> {
    stage_for(tx, input, timezone, false).await
}

async fn stage_for(
    tx: &Transaction<'_>,
    input: LinuxDoFixtureBindLogin<'_>,
    timezone: &str,
    second_factor: bool,
) -> Result<Staged, ProfileError> {
    let LinuxDoFixtureBindLogin {
        receipt,
        token,
        browser,
        verified,
        choice,
    } = input;
    let (display_name, avatar, binding) =
        match lock_for(tx, receipt, token, browser, verified, second_factor).await? {
            Guard::AdminOnly => return Ok(Staged::AdminOnly),
            Guard::SecondFactor => return Ok(Staged::SecondFactor),
            Guard::Checked {
                display_name,
                avatar,
                binding,
            } => (display_name, avatar, binding),
        };
    let edits = choice
        .select(Some(&display_name), Some(&avatar))
        .ok_or(ProfileError::Missing)?;
    edits
        .insert_choice_identity(
            tx,
            receipt,
            if second_factor {
                NewIdentityOwner::VerifiedWithTotp(verified.id)
            } else {
                NewIdentityOwner::VerifiedExisting(verified.id)
            },
        )
        .await?;
    // Match applyPendingOAuthBindingTx: claim and apply defaults after
    // the decision, before the avatar. A failed term aborts the unit.
    let grants =
        first_bind::apply_with_snapshot(tx, verified.id, timezone, first_bind::Source::LinuxDo)
            .await?;
    edits.apply_avatar(tx, verified.id).await?;
    Ok(Staged::Checked { binding, grants })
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
                &verified.totp_enabled,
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
    /// Existing synthetic owner only. The caller verifies the password before
    /// admission. Callbacks must be synchronous and private; the reservation
    /// must be reversible on Drop. No credential may be published here.
    pub async fn complete_linuxdo_fixture_bind_login<T>(
        &self,
        input: LinuxDoFixtureBindLogin<'_>,
        prepare: impl FnOnce(&Identity, bool) -> Option<T>,
        ready: impl FnOnce(&T) -> bool,
    ) -> Result<(T, Identity), ProfileError> {
        self.complete_binding(input, false, prepare, ready).await
    }

    /// Only after the trusted adapter has consumed the matching one-time
    /// password challenge and verified the exact current encrypted TOTP key.
    pub async fn complete_linuxdo_fixture_bind_after_totp<T>(
        &self,
        input: LinuxDoFixtureBindLogin<'_>,
        prepare: impl FnOnce(&Identity, bool) -> Option<T>,
        ready: impl FnOnce(&T) -> bool,
    ) -> Result<(T, Identity), ProfileError> {
        self.complete_binding(input, true, prepare, ready).await
    }

    async fn complete_binding<T>(
        &self,
        input: LinuxDoFixtureBindLogin<'_>,
        second_factor: bool,
        prepare: impl FnOnce(&Identity, bool) -> Option<T>,
        ready: impl FnOnce(&T) -> bool,
    ) -> Result<(T, Identity), ProfileError> {
        let (receipt, verified) = (input.receipt, input.verified);
        self.identity_write(async move |tx| {
            let staged = stage_for(tx, input, &self.server_timezone, second_factor).await?;
            let binding = match staged {
                Staged::Checked { binding, .. } => binding,
                Staged::AdminOnly => return Err(ProfileError::BindAdminOnly),
                Staged::SecondFactor => return Err(ProfileError::BindSecondFactor),
            };
            // Adoption and first-bind defaults may have changed the profile.
            // Reserve against the actual row the transaction will publish.
            let user = read_identity_row(tx, verified.id).await?;
            let held = prepare(&user, binding).ok_or(ProfileError::Store(StoreError::Busy))?;
            // Acquire the same relation lock as UPDATE before taking the final
            // READ COMMITTED snapshot. The pending row is already locked, but
            // an intervening SHARE lock can still delay the first write.
            tx.batch_execute("LOCK TABLE public.pending_auth_sessions IN ROW EXCLUSIVE MODE")
                .await
                .map_err(read_error)?;
            staged.recheck(tx, receipt, verified).await?;
            if !pending_logout::consume_locked(tx, receipt.session).await?
                || !receipt.live()
                || !ready(&held)
            {
                return Err(ProfileError::CredentialsChanged);
            }
            Ok((held, user))
        })
        .await
    }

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
            let input = LinuxDoFixtureBindLogin {
                receipt,
                token,
                browser,
                verified,
                choice,
            };
            let result = stage(tx, input, &self.server_timezone).await?;
            result.recheck(tx, receipt, verified).await?;
            tx.batch_execute("ROLLBACK TO SAVEPOINT bind_preview; RELEASE SAVEPOINT bind_preview")
                .await
                .map_err(read_error)?;
            Ok(match result {
                Staged::AdminOnly => PendingExchange::LoginAdminOnly,
                Staged::SecondFactor | Staged::Checked { .. } => PendingExchange::Unsupported,
            })
        })
        .await
    }
}
