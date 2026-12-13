//! Existing-owner login only. No row locks, writes, credentials or user data
//! leave this read. Completion must recheck under lock in its own transaction.
use super::{LinuxDoFixtureReceipt, LocalStore};
use crate::{database_error, profile::PendingExchange, registration::RegistrationError};

impl LinuxDoFixtureReceipt {
    pub fn is_login(&self) -> bool {
        self.login_identity.is_some()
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
        let Some((identity, identity_version)) = receipt.login_identity else {
            return Ok(Unsupported);
        };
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
            let row = tx
                .query_opt(
                    include_str!("linuxdo_login_check.sql"),
                    &[
                        &receipt.session,
                        &token,
                        &browser,
                        &receipt.session_version,
                        &receipt.target,
                        &receipt.user_version,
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
