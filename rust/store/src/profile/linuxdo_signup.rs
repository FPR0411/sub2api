//! Transaction step only. The caller rolls back every error. Do not expose a
//! commit path until proof reservation and credential publication are wired.
use super::{LockedCreation, ProfileError};
use crate::{
    profile::{LinuxDoFixtureChoice, first_bind},
    registration::{
        CheckedAccount, DomainQuota, Invitation, PasswordRegistration, RegistrationError,
        stage_account,
    },
    settings::{SettingsError, SettingsLimits, read_rows},
};

#[derive(Debug, thiserror::Error)]
pub(super) enum SignupError {
    #[error(transparent)]
    Profile(#[from] ProfileError),
    #[error(transparent)]
    Registration(#[from] RegistrationError),
}

const SWITCH: &str = "auth_source_default_linuxdo_grant_on_signup";
const BALANCE: &str = "auth_source_default_linuxdo_balance";
const CONCURRENCY: &str = "auth_source_default_linuxdo_concurrency";
const KEYS: &[&str] = &[
    "registration_enabled",
    "backend_mode_enabled",
    "turnstile_enabled",
    "tencent_captcha_enabled",
    "aliyun_captcha_enabled",
    "email_verify_enabled",
    "force_email_on_third_party_signup",
    "invitation_code_enabled",
    "default_balance",
    "default_concurrency",
    SWITCH,
    BALANCE,
    CONCURRENCY,
];

impl LockedCreation<'_, '_> {
    pub(super) async fn stage_signup(
        self,
        hash: &str,
        invitation: Option<Invitation<'_>>,
        quota: Option<DomainQuota>,
        choice: LinuxDoFixtureChoice,
    ) -> Result<i64, SignupError> {
        let tx = self.tx;
        let receipt = self.request.receipt;
        let edits = choice
            .select(Some(&self.display_name), Some(&self.avatar))
            .ok_or(ProfileError::Missing)?;
        let limits = SettingsLimits {
            value_bytes: 65536,
            query_rows: KEYS.len(),
            ..Default::default()
        };
        let rows = read_rows(tx, limits, Some(KEYS))
            .await
            .map_err(|e| match e {
                SettingsError::Store(e) => ProfileError::Store(e),
                _ => ProfileError::DataLimit,
            })?;
        let value = |key: &str| {
            rows.iter()
                .find(|row| row.key() == key)
                .map(|row| row.value())
        };
        let enabled = |key: &str| value(key) == Some("true");
        let stamp = self.request.stamp;
        if !enabled("registration_enabled")
            || enabled("backend_mode_enabled")
            || enabled("turnstile_enabled")
            || enabled("tencent_captcha_enabled")
            || enabled("aliyun_captcha_enabled")
            || enabled("email_verify_enabled") != stamp.verify
            || enabled("force_email_on_third_party_signup") != stamp.force
            || !receipt.live()
        {
            return Err(ProfileError::CredentialsChanged.into());
        }
        if enabled("invitation_code_enabled") != invitation.is_some() {
            return Err(RegistrationError::InvalidInvitation.into());
        }
        // A disabled provider uses the global defaults, never email grants.
        let (balance, concurrency) = if enabled(SWITCH) {
            first_bind::amounts(|key| value(key).unwrap_or_default(), BALANCE, CONCURRENCY)
        } else {
            let balance = value("default_balance")
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|n| n.is_finite() && *n >= 0.)
                .unwrap_or(0.);
            let concurrency = value("default_concurrency")
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(5);
            (balance, concurrency)
        };
        let balance = format!("{balance:.8}");
        let settings: Vec<_> = KEYS.iter().map(|&key| (key, value(key))).collect();
        let checked = CheckedAccount::linuxdo(PasswordRegistration {
            email: self.request.email,
            password_hash: hash,
            invitation,
            domain_quota: quota,
            balance: &balance,
            concurrency: concurrency
                .try_into()
                .map_err(|_| ProfileError::DataLimit)?,
            rpm_limit: 0,
            settings: &settings,
            promo_code: None,
            affiliate_code: None,
        })?;
        let user = stage_account(tx, checked).await?;
        edits.insert_signup_identity(tx, receipt, user).await?;
        edits.apply_avatar(tx, user).await?;
        if !receipt.live() {
            return Err(ProfileError::CredentialsChanged.into());
        }
        Ok(user)
    }
}
