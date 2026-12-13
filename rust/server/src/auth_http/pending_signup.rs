//! Only for a preflighted synthetic account on the opted-in test router.
use super::*;
use crate::email_verification::MailboxProof;
use serde_json::Value;
use sub2api_store::{
    profile::LinuxDoFixtureReceipt, registration::RegistrationError, settings::SettingsValues,
};

pub(super) struct Verified<'a> {
    pub(super) receipt: LinuxDoFixtureReceipt,
    pub(super) token: &'a str,
    pub(super) browser: &'a str,
    pub(super) email: &'a str,
    pub(super) creation: CreationFields,
    pub(super) invitation: Option<super::super::Invitation<'a>>,
    pub(super) quota: Option<super::super::DomainQuota>,
    pub(super) proof: MailboxProof<'a>,
    pub(super) policy: &'a SettingsValues,
    pub(super) fingerprint: &'a str,
}
impl Verified<'_> {
    pub(super) async fn commit(self, panel: &Panel) -> Result<Value, Response> {
        use sub2api_auth::password::PasswordError;
        let Self {
            receipt,
            token,
            browser,
            email,
            creation,
            invitation,
            quota,
            proof,
            policy,
            fingerprint,
        } = self;
        // No connection or transaction held while awaiting the bounded worker.
        let hash = panel
            .passwords
            .hash(creation.password.as_bytes())
            .await
            .map_err(|error| match error {
                PasswordError::PasswordTooLong => {
                    bad_request("Invalid request: password exceeds 72 bytes")
                }
                _ => unavailable(),
            })?;
        drop(creation.password);
        let signup = sub2api_store::profile::LinuxDoFixtureSignup {
            receipt,
            token,
            browser,
            email,
            password_hash: hash.expose_hash(),
            affiliate_code: Some(creation.affiliate.as_str()),
            invitation,
            quota,
            address_policy: policy,
            choice: creation.choice,
        };
        let result = panel
            .store
            .complete_linuxdo_fixture_signup(
                signup,
                |r, n, a| projection(r, n, a).is_some(),
                |user, bound| {
                    super::super::reserve_pair(panel, user, if bound { fingerprint } else { "" })
                },
                |(hold, _)| {
                    // This is the last synchronous decision before COMMIT. Earlier
                    // errors release the proof. Once COMMIT is possible, a lost
                    // acknowledgement must not restore a potentially spent code.
                    let Ok(now) = clock() else { return false };
                    hold.ready(now) && proof.consume(email, now).is_ok()
                },
            )
            .await;
        let ((hold, pair), user) = match result {
            Ok(done) => done,
            Err(
                ProfileError::Registration(RegistrationError::SettingsChanged)
                | ProfileError::CredentialsChanged,
            ) => {
                // A policy change can abort after bcrypt or the final row wait.
                // Report a confirmed closure without replaying the transaction.
                // Never reinterpret an uncertain commit as a policy denial.
                check_signup_open(panel, email).await?;
                return Err(unavailable());
            }
            Err(ProfileError::Registration(e)) => return Err(super::super::registration_error(e)),
            Err(_) => return Err(unavailable()),
        };
        // The store has returned its admission and connection. Match the
        // existing mock login: optional activity precedes publication.
        if panel.store.record_successful_login(&user).await.is_err() {
            eprintln!("Unable to record successful login activity");
        }
        hold.publish(clock()?).map_err(|_| unavailable())?;
        Ok(pair)
    }
}
#[cfg(test)]
#[path = "pending_signup_tests.rs"]
mod tests;
