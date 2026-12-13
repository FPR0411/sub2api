//! A compatibility email can suggest the next screen. It is never ownership.
use super::{Authority, LinuxDoFixtureReceipt, ProfileError, read_error};
use crate::{database_error, profile::PendingExchange, registration::RegistrationError};
use deadpool_postgres::Transaction;
use serde_json::{Value, json};
use tokio_postgres::Row;

const CONTEXT: &str = include_str!("linuxdo_unlinked.sql");

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Stamp {
    candidate: Option<(i64, i64)>,
    verify: bool,
    force: bool,
    submitted: bool,
}

impl LinuxDoFixtureReceipt {
    /// Only an outstanding account choice can enter synthetic password checks.
    /// The caller must also revalidate the stored session and suggestion.
    pub fn is_choice(&self) -> bool {
        matches!(self.authority, Authority::Choice(_))
    }

    /// Compare only after checking the password. Never expose the target id
    /// or treat an email hint as the authenticated identity.
    pub fn permits_choice_user(&self, user_id: i64) -> bool {
        user_id > 0
            && matches!(self.authority,Authority::Choice(stamp)
            if stamp.candidate.is_none_or(|(target,_)|target==user_id))
    }
}

impl Stamp {
    fn read(row: &Row, submitted: bool) -> Result<Self, tokio_postgres::Error> {
        Ok(Self {
            submitted,
            candidate: row
                .try_get::<_, Option<i64>>("id")?
                .zip(row.try_get("version")?),
            verify: row.try_get("verify_email")?,
            force: row.try_get("force_email")?,
        })
    }
    // Construct the same public fields at issuance and exchange. Never copy
    // arbitrary local_flow_state keys (including promo or credentials).
    fn completion(
        &self,
        subject: &str,
        compat: Option<&str>,
        email: &str,
        redirect: &str,
    ) -> Value {
        let mut fields = json!({
            "redirect": redirect, "adoption_required": true, "create_account_allowed": true,
            "existing_account_email": if self.submitted {""} else {email},
            "existing_account_bindable": self.candidate.is_some(),
        });
        if let Some(value) = compat {
            fields["compat_email"] = value.into();
        }
        if self.candidate.is_some() && !self.submitted {
            fields["step"] = "choose_account_action_required".into();
            fields["choice_reason"] = "compat_email_match".into();
            fields["email"] = email.into();
            fields["resolved_email"] = format!("linuxdo-{subject}@linuxdo-connect.invalid").into();
            fields["force_email_on_signup"] = self.force.into();
        } else {
            fields["step"] = "create_account_required".into();
            fields["email_binding_required"] = true.into();
            fields["force_email_on_signup"] = true.into();
            fields["choice_reason"] = if self.verify {
                "email_verification_required"
            } else {
                "force_email_on_signup"
            }
            .into();
        }
        if self.submitted {
            submitted_choice(&mut fields, email);
        }
        fields
    }
}

pub(super) async fn suggest(
    tx: &Transaction<'_>,
    subject: &str,
    compat: Option<&str>,
    flow: &mut Value,
) -> Result<(Authority, Option<i64>, String), ProfileError> {
    // Only synthetic mailboxes may participate. Do not look up real addresses
    // or treat a reserved provider domain as a compatibility account.
    if let Some(value) = compat {
        let Some((local, domain)) = value.split_once('@') else {
            return Err(ProfileError::Missing);
        };
        if !domain.eq_ignore_ascii_case("example.invalid")
            || local.is_empty()
            || local.len() > 64
            || !local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
        {
            return Err(ProfileError::Missing);
        }
    }
    let rows = tx
        .query(
            CONTEXT,
            &[&None::<i64>, &"", &"", &0i64, &subject, &compat, &false],
        )
        .await
        .map_err(read_error)?;
    let row = rows.first().ok_or(ProfileError::Missing)?;
    match row.try_get::<_, &str>("state").map_err(read_error)? {
        "ok" => {}
        "unavailable" => return Err(ProfileError::DataLimit),
        _ => return Err(ProfileError::Missing),
    }
    if rows.len() != 1 {
        return Err(ProfileError::AmbiguousEmail);
    }
    let stamp = Stamp::read(row, false).map_err(read_error)?;
    let resolved = if stamp.candidate.is_some() {
        row.try_get::<_, Option<String>>("email")
            .map_err(read_error)?
            .ok_or(ProfileError::Missing)?
    } else if stamp.verify || stamp.force {
        String::new()
    } else {
        // Direct registration and invitation handling are separate operations.
        return Err(ProfileError::Missing);
    };
    let redirect = flow["completion_response"]["redirect"]
        .as_str()
        .ok_or(ProfileError::InvalidProvider)?;
    flow["completion_response"] = stamp.completion(subject, compat, &resolved, redirect);
    Ok((
        Authority::Choice(stamp),
        stamp.candidate.map(|p| p.0),
        resolved,
    ))
}

pub(super) async fn inspect(
    tx: &Transaction<'_>,
    receipt: LinuxDoFixtureReceipt,
    expected: Stamp,
    token: &str,
    browser: &str,
) -> Result<PendingExchange, RegistrationError> {
    use PendingExchange::*;
    let rows = tx
        .query(
            CONTEXT,
            &[
                &receipt.session,
                &token,
                &browser,
                &receipt.session_version,
                &"",
                &None::<&str>,
                &expected.submitted,
            ],
        )
        .await
        .map_err(database_error)?;
    let [row] = rows.as_slice() else {
        return Ok(NotFound);
    };
    match row.try_get::<_, &str>("state").map_err(database_error)? {
        "consumed" => return Ok(Consumed),
        "expired" => return Ok(Expired),
        "mismatch" => return Ok(BrowserMismatch),
        "unavailable" => return Ok(Unavailable),
        "ok" => {}
        _ => return Ok(NotFound),
    }
    if !receipt.live()
        || expected != Stamp::read(row, expected.submitted).map_err(database_error)?
    {
        return Ok(NotFound);
    }
    let email: Option<&str> = row.try_get("email").map_err(database_error)?;
    if expected.candidate.is_some() != email.is_some() {
        return Ok(NotFound);
    }
    let redirect: &str = row.try_get("redirect").map_err(database_error)?;
    let display_name: &str = row.try_get("display_name").map_err(database_error)?;
    let avatar: &str = row.try_get("avatar").map_err(database_error)?;
    if display_name.len() > 512 || avatar.len() > 2048 {
        return Ok(Unsupported);
    }
    let fields = expected.completion(
        row.try_get("subject").map_err(database_error)?,
        row.try_get("compat").map_err(database_error)?,
        email.unwrap_or_default(),
        redirect,
    );
    Ok(AccountChoice {
        fields,
        display_name: display_name.into(),
        avatar: avatar.into(),
    })
}

// Preserve the original creation reason, compatibility hint and empty
// existing_account_email, just as Go merges rather than replaces this page.
fn submitted_choice(fields: &mut Value, email: &str) {
    fields["step"] = "choose_account_action_required".into();
    fields["existing_account_bindable"] = true.into();
    fields["email"] = email.into();
    fields["resolved_email"] = email.into();
}

#[path = "linuxdo_select.rs"]
mod select;

#[path = "linuxdo_bind_login.rs"]
mod bind_login;
