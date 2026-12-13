//! PostgreSQL half of the browser logout flow. No pending JSON or provider
//! credentials leave the database, even for sessions created by the Go server.
use super::{LocalStore, ProfileError, read_error};

// Go treats a blank stored key as a legacy session. Even for those rows,
// logout requires two nonblank browser cookies before doing any database I/O.
pub(super) const GO_SPACE: &str = concat!(
    " \t\n\r\u{b}\u{c}\u{85}\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}",
    "\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}",
    "\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}",
);

impl LocalStore {
    /// Only the successful consumer sees true. The HTTP logout response must
    /// not reveal whether a token exists, expired or matched its browser.
    pub async fn consume_pending_logout(
        &self,
        token: &str,
        browser: &str,
    ) -> Result<bool, ProfileError> {
        let token = token.trim();
        let browser = browser.trim();
        if token.is_empty()
            || browser.is_empty()
            || token.len() > 4096
            || browser.len() > 4096
            || token.contains('\0')
            || browser.contains('\0')
        {
            return Ok(false);
        }
        self.identity_write(async |tx| {
            tx.batch_execute("SET LOCAL lock_timeout='500ms'")
                .await
                .map_err(read_error)?;
            // Filter before locking. READ COMMITTED rechecks the row after a
            // concurrent consume or browser-key change. Use a new statement
            // for the deadlines so time spent waiting cannot extend validity.
            let row = tx
                .query_opt(
                    "SELECT id FROM public.pending_auth_sessions
                 WHERE session_token=$1 AND consumed_at IS NULL
                   AND (browser_session_key=$2 OR btrim(browser_session_key,$3)='')
                 FOR UPDATE",
                    &[&token, &browser, &GO_SPACE],
                )
                .await
                .map_err(read_error)?;
            let Some(row) = row else {
                return Ok(false);
            };
            let id: i64 = row.get(0);
            consume_locked(tx, id).await
        })
        .await
    }
}

// Caller holds the matching session row lock. Check the time again after
// any wait or grant work and scrub the same four credentials as Go.
pub(super) async fn consume_locked(
    tx: &deadpool_postgres::Transaction<'_>,
    id: i64,
) -> Result<bool, ProfileError> {
    let changed = tx.execute(
        "UPDATE public.pending_auth_sessions
         SET consumed_at=statement_timestamp(),updated_at=statement_timestamp(),
             completion_code_hash='',completion_code_expires_at=NULL,
             local_flow_state=CASE
               WHEN jsonb_typeof(local_flow_state->'completion_response')='object'
               THEN jsonb_set(local_flow_state,'{completion_response}',
                    (local_flow_state->'completion_response') -
                    ARRAY['access_token','refresh_token','expires_in','token_type']::text[],false)
               ELSE local_flow_state END
         WHERE id=$1 AND consumed_at IS NULL AND expires_at>=statement_timestamp()
           AND (completion_code_expires_at IS NULL OR completion_code_expires_at>=statement_timestamp())",
        &[&id],
    )
    .await
    .map_err(read_error)?;
    Ok(changed == 1)
}
