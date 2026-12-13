//! Only for a receipt produced by the disposable mock. Re-read the rows in
//! lock order; the read-only eligibility result is never a write authority.
use super::{
    LinuxDoFixtureChoice, LinuxDoFixtureReceipt, LocalStore, ProfileError, lock_user, read_error,
};
use crate::{
    StoreError,
    identity::{Identity, read_identity_row},
    profile::pending_logout,
};
use deadpool_postgres::Transaction;

impl LocalStore {
    /// `prepare` must be synchronous, private and reversible on Drop. Its value
    /// is delivered to the caller only after the transaction acknowledges COMMIT.
    pub async fn complete_linuxdo_fixture_login<T>(
        &self,
        receipt: LinuxDoFixtureReceipt,
        token: &str,
        browser: &str,
        choice: LinuxDoFixtureChoice,
        prepare: impl FnOnce(&Identity, bool, &str, &str, &str) -> Option<T>,
    ) -> Result<Option<(T, Identity)>, ProfileError> {
        let super::Authority::Login {
            target,
            user_version,
            identity: (identity, version),
        } = receipt.authority
        else {
            return Ok(None);
        };
        if std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1")
            || !receipt.live()
            || token.len() != 48
            || browser.len() != 43
            || token.contains('\0')
            || browser.contains('\0')
        {
            return Ok(None);
        }
        self.identity_write(async move |tx| {
            tx.batch_execute("SET LOCAL lock_timeout='500ms'")
                .await
                .map_err(read_error)?;
            let Some(owner) = lock_user(tx, Some(target), "").await? else {
                return Ok(None);
            };
            if owner.version != user_version {
                return Ok(None);
            }
            let session = receipt.session;
            let row = tx
                .query_opt(
                    include_str!("linuxdo_login_complete.sql"),
                    &[
                        &session,
                        &token,
                        &browser,
                        &target,
                        &receipt.session_version,
                        &owner.email,
                        &identity,
                        &version,
                    ],
                )
                .await
                .map_err(read_error)?;
            let Some(row) = row else { return Ok(None) };
            let user = read_identity_row(tx, target).await?;
            // No fallback around a two-factor challenge. The fixture does not
            // accept a client-supplied proof or an unknown role.
            if user.totp_enabled || !matches!(user.role.as_str(), "user" | "admin") {
                return Ok(None);
            }
            let (admin_only, bind_session) = policy(tx).await?;
            if (admin_only && user.role != "admin") || !receipt.live() {
                return Ok(None);
            }
            let name: &str = row.try_get(1).map_err(read_error)?;
            let avatar: &str = row.try_get(2).map_err(read_error)?;
            let Some(edits) = choice.select(Some(name), Some(avatar)) else {
                return Ok(None);
            };
            // The response carries the original suggestions. Only the saved
            // name is truncated, and login never grants first-bind defaults.
            let prepared = prepare(
                &user,
                bind_session,
                row.try_get(0).map_err(read_error)?,
                name,
                avatar,
            )
            .ok_or(ProfileError::Store(StoreError::Busy))?;
            edits.apply_identity(tx, session, target).await?;
            edits.apply_avatar(tx, target).await?;
            if !receipt.live() || !pending_logout::consume_locked(tx, session).await? {
                return Err(ProfileError::CredentialsChanged);
            }
            Ok(Some((prepared, user)))
        })
        .await
    }
}

// The opted-in fixture explicitly seeds both keys. A missing or oversized
// policy is not evidence that a restriction is disabled. Lock through commit.
pub(super) async fn policy(tx: &Transaction<'_>) -> Result<(bool, bool), ProfileError> {
    let rows=tx.query("SELECT key,value='true' FROM public.settings
        WHERE key IN ('backend_mode_enabled','session_binding_enabled') AND octet_length(value)<=16384
        ORDER BY key FOR SHARE",&[]).await.map_err(read_error)?;
    let [mode, binding] = rows.as_slice() else {
        return Err(ProfileError::DataLimit);
    };
    Ok((
        mode.try_get(1).map_err(read_error)?,
        binding.try_get(1).map_err(read_error)?,
    ))
}
