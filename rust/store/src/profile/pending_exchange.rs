//! Read-only preflight. No credential, target id or raw JSON crosses this boundary.
use super::{LocalStore, pending_logout::GO_SPACE};
use crate::{database_error, registration::RegistrationError};

/// Advisory only: even a matching snapshot is never authority to bind or sign in.
/// A future consumer must lock the row and repeat all checks in its transaction.
pub enum PendingExchange {
    NotFound,
    Consumed,
    Expired,
    BrowserMismatch,
    InvalidCompletion,
    InvalidRegistration,
    RegistrationContext,
    BrowserContext,
    Suggestion {
        redirect: String,
        display_name: String,
        avatar: String,
    },
    // The issuing mock alone may inspect an existing-identity login. Even the
    // eligible outcome is advisory; never issue credentials from a snapshot.
    LoginEligible,
    AccountChoice {
        fields: serde_json::Value,
        display_name: String,
        avatar: String,
    },
    LoginUserNotFound,
    LoginInactive,
    LoginAdminOnly,
    Unavailable,
    Unsupported,
}

enum Inspection {
    Browser,
    Registration,
    Exchange { suggestion: bool },
}

impl LocalStore {
    /// Bind-login reads the browser session before considering a password.
    /// A target is allowed; neither a registration step nor a completion
    /// payload is required. BrowserContext is never proof of user identity.
    pub async fn inspect_pending_browser(
        &self,
        token: &str,
        browser: &str,
    ) -> Result<PendingExchange, RegistrationError> {
        self.pending_context(token, browser, Inspection::Browser)
            .await
    }

    pub async fn inspect_pending_exchange(
        &self,
        token: &str,
        browser: &str,
        request_suggestion: bool,
    ) -> Result<PendingExchange, RegistrationError> {
        self.pending_context(
            token,
            browser,
            Inspection::Exchange {
                suggestion: request_suggestion,
            },
        )
        .await
    }

    /// Session and intent only. This never searches for the submitted address.
    pub async fn inspect_pending_registration(
        &self,
        token: &str,
        browser: &str,
    ) -> Result<PendingExchange, RegistrationError> {
        self.pending_context(token, browser, Inspection::Registration)
            .await
    }

    async fn pending_context(
        &self,
        token: &str,
        browser: &str,
        inspection: Inspection,
    ) -> Result<PendingExchange, RegistrationError> {
        let token = token.trim();
        let browser = browser.trim();
        if token.is_empty() || token.len() > 4096 || token.contains('\0') {
            return Ok(PendingExchange::NotFound);
        }
        if browser.is_empty() || browser.len() > 4096 || browser.contains('\0') {
            return Ok(PendingExchange::BrowserMismatch);
        }
        self.registration_read(async |tx| {
            let row = tx
                .query_opt(
                    include_str!("pending_exchange.sql"),
                    &[
                        &token,
                        &browser,
                        &GO_SPACE,
                        &matches!(inspection, Inspection::Exchange { suggestion: true }),
                        &matches!(inspection, Inspection::Registration),
                        &matches!(inspection, Inspection::Browser),
                    ],
                )
                .await
                .map_err(database_error)?;
            let Some(row) = row else {
                return Ok(PendingExchange::NotFound);
            };
            Ok(match row.try_get::<_, &str>(0).map_err(database_error)? {
                "consumed" => PendingExchange::Consumed,
                "expired" => PendingExchange::Expired,
                "mismatch" => PendingExchange::BrowserMismatch,
                "registration" => PendingExchange::RegistrationContext,
                "browser" => PendingExchange::BrowserContext,
                "invalid_registration" => PendingExchange::InvalidRegistration,
                "invalid" => PendingExchange::InvalidCompletion,
                "candidate" => {
                    let redirect: Option<String> = row.try_get(1).map_err(database_error)?;
                    let display_name: Option<String> = row.try_get(2).map_err(database_error)?;
                    let avatar: Option<String> = row.try_get(3).map_err(database_error)?;
                    match (redirect, display_name, avatar) {
                        (Some(redirect), Some(display_name), Some(avatar)) => {
                            PendingExchange::Suggestion {
                                redirect,
                                display_name,
                                avatar,
                            }
                        }
                        _ => PendingExchange::Unsupported,
                    }
                }
                _ => PendingExchange::Unsupported,
            })
        })
        .await
    }
}
