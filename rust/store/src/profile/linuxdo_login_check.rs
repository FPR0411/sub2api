//! Read-only dispatch by original receipt. Existing-owner completion must
//! recheck under lock; account suggestions are never eligible to sign in.
use super::{Authority, LinuxDoFixtureReceipt, LocalStore, unlinked};
use crate::{database_error, profile::PendingExchange, registration::RegistrationError};

impl LinuxDoFixtureReceipt {
    /// Login intent includes nonterminal choices, not permission to issue tokens.
    pub fn is_login(&self) -> bool {
        !matches!(self.authority, Authority::Binding { .. })
    }
}

impl LocalStore {
    pub async fn inspect_linuxdo_login(
        &self,
        receipt: LinuxDoFixtureReceipt,
        token: &str,
        browser: &str,
    ) -> Result<PendingExchange, RegistrationError> {
        use PendingExchange::*;
        if std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1") || !receipt.live() {
            return Ok(Unsupported);
        }
        if token.len() != 48 || token.contains('\0') {
            return Ok(NotFound);
        }
        if browser.is_empty() || browser.len() > 4096 || browser.contains('\0') {
            return Ok(BrowserMismatch);
        }
        self.registration_read(async |tx| {
            let (target, user_version, identity, identity_version) = match receipt.authority {
                Authority::Choice(stamp) => {
                    return unlinked::inspect(tx, receipt, stamp, token, browser).await;
                }
                Authority::Binding { .. } => return Ok(Unsupported),
                Authority::Login {
                    target,
                    user_version,
                    identity: (id, version),
                } => (target, user_version, id, version),
            };
            let row = tx
                .query_opt(
                    include_str!("linuxdo_login_check.sql"),
                    &[
                        &receipt.session,
                        &token,
                        &browser,
                        &receipt.session_version,
                        &target,
                        &user_version,
                        &identity,
                        &identity_version,
                    ],
                )
                .await
                .map_err(database_error)?;
            let Some(row) = row else { return Ok(NotFound) };
            Ok(match row.try_get::<_, &str>(0).map_err(database_error)? {
                "consumed" => Consumed,
                "expired" => Expired,
                "mismatch" => BrowserMismatch,
                "changed" => NotFound,
                "missing_user" => LoginUserNotFound,
                "inactive" => LoginInactive,
                "admin_only" => LoginAdminOnly,
                "eligible" if receipt.live() => LoginEligible,
                "eligible" => Unsupported,
                _ => Unavailable,
            })
        })
        .await
    }
}
