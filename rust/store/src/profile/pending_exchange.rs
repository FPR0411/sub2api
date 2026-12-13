//! Read-only preflight. No credential, target id or stored JSON crosses this boundary.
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
    Unsupported,
}

impl LocalStore {
    pub async fn inspect_pending_exchange(
        &self,
        token: &str,
        browser: &str,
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
            // Evaluate in Go order. Older rows may have a blank stored key;
            // still require a browser cookie and never complete those rows here.
            let row = tx.query_opt(
                "SELECT CASE
                   WHEN consumed_at IS NOT NULL THEN 'consumed'
                   WHEN expires_at < statement_timestamp()
                     OR completion_code_expires_at < statement_timestamp() THEN 'expired'
                   WHEN octet_length(browser_session_key)>4096 THEN 'mismatch'
                   WHEN btrim(browser_session_key,$3) NOT IN ('',$2) THEN 'mismatch'
                   WHEN jsonb_typeof(local_flow_state->'completion_response') IS DISTINCT FROM 'object'
                     THEN 'invalid'
                   ELSE 'unsupported' END
                 FROM public.pending_auth_sessions WHERE session_token=$1",
                &[&token, &browser, &GO_SPACE],
            ).await.map_err(database_error)?;
            let Some(row) = row else {
                return Ok(PendingExchange::NotFound);
            };
            Ok(match row.try_get::<_, &str>(0).map_err(database_error)? {
                "consumed" => PendingExchange::Consumed,
                "expired" => PendingExchange::Expired,
                "mismatch" => PendingExchange::BrowserMismatch,
                "invalid" => PendingExchange::InvalidCompletion,
                _ => PendingExchange::Unsupported,
            })
        })
        .await
    }
}
