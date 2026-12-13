//! Resolve a synthetic mailbox without SMTP, credential issuance or binding.
use super::{
    Authority, LinuxDoFixtureReceipt, PendingExchange, ProfileError, Stamp, inspect, read_error,
    submitted_choice,
};
use crate::{LocalStore, profile::PendingAccountAction};
use deadpool_postgres::Transaction;
use serde_json::Value;

// Never accept a submitted choice, targeted login, or binding receipt as
// authority to create a new account. Validate before taking a pool slot.
struct CreationRequest<'a> {
    receipt: LinuxDoFixtureReceipt,
    stamp: Stamp,
    token: &'a str,
    browser: &'a str,
    email: &'a str,
}

// The original pending row is locked for the lifetime of this transaction.
// A successful preflight in a different transaction is never a substitute.
struct LockedCreation<'t, 'db> {
    request: &'t CreationRequest<'t>,
    tx: &'t Transaction<'db>,
    fields: Value,
    promo: Option<String>,
    display_name: String,
    avatar: String,
}
impl<'a> CreationRequest<'a> {
    fn new(
        receipt: LinuxDoFixtureReceipt,
        token: &'a str,
        browser: &'a str,
        email: &'a str,
    ) -> Result<Self, ProfileError> {
        let Authority::Choice(stamp) = receipt.authority else {
            return Err(ProfileError::Missing);
        };
        if stamp.candidate.is_some()
            || stamp.submitted
            || !receipt.live()
            || std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1")
            || token.len() != 48
            || browser.len() != 43
            || token.contains('\0')
            || browser.contains('\0')
            || email.len() > 254
            || !email.strip_suffix("@example.invalid").is_some_and(|local| {
                !local.is_empty()
                    && local
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b"@<>(),;:\\\"[]".contains(&b))
            })
        {
            return Err(ProfileError::Missing);
        }
        Ok(Self {
            receipt,
            stamp,
            token,
            browser,
            email,
        })
    }
    async fn lock<'t, 'db>(
        &'t self,
        tx: &'t Transaction<'db>,
        safe: impl FnOnce(&str, &str, &str) -> bool,
    ) -> Result<LockedCreation<'t, 'db>, ProfileError> {
        let Self {
            receipt,
            stamp,
            token,
            browser,
            ..
        } = *self;
        tx.batch_execute("SET LOCAL lock_timeout='500ms'")
            .await
            .map_err(read_error)?;
        // Always check the original intent, token, browser and version.
        // A waiting request must not replace the winner's target.
        // Capture the original bounded promo under the issuing row's xmin.
        // Do not put it in the public choice projection or reload after COMMIT.
        let row = tx
            .query_opt(
                "SELECT CASE WHEN jsonb_typeof(local_flow_state->'promo_code')='string'
                      AND octet_length(local_flow_state->>'promo_code')<=2048
                    THEN local_flow_state->>'promo_code' END
             FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2
               AND browser_session_key=$3 AND xmin::text::bigint=$4 AND target_user_id IS NULL
               AND consumed_at IS NULL AND intent='login' AND resolved_email=''
               AND local_flow_state#>>'{completion_response,step}'='create_account_required'
             FOR UPDATE",
                &[&receipt.session, &token, &browser, &receipt.session_version],
            )
            .await
            .map_err(read_error)?
            .ok_or(ProfileError::CredentialsChanged)?;
        let context = inspect(tx, receipt, stamp, token, browser)
            .await
            .map_err(|_| ProfileError::DataLimit)?;
        if matches!(context, PendingExchange::Unavailable) {
            return Err(ProfileError::DataLimit);
        }
        let PendingExchange::AccountChoice {
            fields,
            display_name,
            avatar,
        } = context
        else {
            return Err(ProfileError::CredentialsChanged);
        };
        let redirect = fields["redirect"].as_str().ok_or(ProfileError::Missing)?;
        if !safe(redirect, &display_name, &avatar) {
            return Err(ProfileError::Missing);
        }
        Ok(LockedCreation {
            request: self,
            tx,
            promo: row.try_get(0).map_err(read_error)?,
            fields,
            display_name,
            avatar,
        })
    }
}

impl LocalStore {
    /// Only a valid creation receipt and zero normalized matches return None.
    /// Missing, inactive and unsupported records are never mail eligibility.
    /// Return the successor receipt only after a confirmed commit. An uncertain
    /// outcome leaves the old receipt pinned to its original row version.
    pub async fn select_linuxdo_fixture_account(
        &self,
        receipt: LinuxDoFixtureReceipt,
        token: &str,
        browser: &str,
        email: &str,
        action: PendingAccountAction,
        safe: impl FnOnce(&str, &str, &str) -> bool,
    ) -> Result<Option<(LinuxDoFixtureReceipt, Value)>, ProfileError> {
        let request = CreationRequest::new(receipt, token, browser, email)?;
        self.identity_write(async move |tx| {
            let LockedCreation {
                request: original,
                promo: _, // Never include reward data in a choice response.
                tx,
                mut fields,
                display_name,
                avatar,
            } = request.lock(tx, safe).await?;
            let mut stamp = original.stamp;
            let email = original.email;
            let rows = tx
                .query(
                    "SELECT id,xmin::text::bigint, status='active' AND email=$1
                    AND email ~ '^rust-panel-[0-9]+-[0-9]+-[0-9]+@example[.]invalid$'
                 FROM public.users WHERE deleted_at IS NULL AND lower(trim(email))=$1
                 ORDER BY id LIMIT 2 FOR SHARE",
                    &[&email],
                )
                .await
                .map_err(read_error)?;
            let candidate = match rows.as_slice() {
                [] if receipt.live() => return Ok(None),
                [] => return Err(ProfileError::CredentialsChanged),
                [user] => user,
                _ => return Err(ProfileError::AmbiguousEmail),
            };
            if !candidate.try_get::<_, bool>(2).map_err(read_error)? {
                return Err(ProfileError::Missing);
            }
            let id: i64 = candidate.try_get(0).map_err(read_error)?;
            let version: i64 = candidate.try_get(1).map_err(read_error)?;
            submitted_choice(&mut fields, email);
            if !display_name.trim().is_empty() {
                fields["suggested_display_name"] = display_name.trim().into();
            }
            if !avatar.trim().is_empty() {
                fields["suggested_avatar_url"] = avatar.trim().into();
            }
            let json = fields.to_string();
            // Guard policy, new links, ambiguity and both deadlines again in
            // the write statement. Retain the promo and original lifetime.
            let updated = tx
                .query_opt(
                    include_str!("linuxdo_select.sql"),
                    &[
                        &receipt.session,
                        &id,
                        &email,
                        &json,
                        &stamp.verify,
                        &stamp.force,
                        &(action == PendingAccountAction::SendCode),
                    ],
                )
                .await
                .map_err(read_error)?
                .ok_or(ProfileError::CredentialsChanged)?;
            if !receipt.live() {
                return Err(ProfileError::CredentialsChanged);
            }
            stamp.candidate = Some((id, version));
            stamp.submitted = true;
            let next = LinuxDoFixtureReceipt {
                session_version: updated.try_get(0).map_err(read_error)?,
                authority: Authority::Choice(stamp),
                ..receipt
            };
            Ok(Some((next, fields)))
        })
        .await
    }
}

#[cfg(test)]
#[path = "linuxdo_creation_tests.rs"]
mod creation_tests;

#[path = "linuxdo_signup.rs"]
mod signup;
