//! Atomic store boundary for the disposable LinuxDo signup fixture. The HTTP
//! route must still supply a real mailbox hold and reversible token reservation.
use super::super::super::confirm::NewIdentityOwner;
use super::{CreationRequest, LockedCreation, ProfileError, read_error};
use crate::{
    LocalStore, StoreError,
    identity::{Identity, read_identity_row},
    profile::{LinuxDoFixtureChoice, LinuxDoFixtureSignup, first_bind, pending_logout},
    registration::{
        CheckedAccount, DomainQuota, Invitation, LINUXDO, PasswordRegistration, RegistrationError,
        check_staged_settings, stage_account, unmet_suffix_allowlist,
    },
    settings::{Setting, SettingsError, SettingsLimits, read_rows},
};

const SWITCH: &str = LINUXDO.enabled;
const BALANCE: &str = "auth_source_default_linuxdo_balance";
const CONCURRENCY: &str = "auth_source_default_linuxdo_concurrency";
const KEYS: &[&str] = &[
    "registration_enabled",
    "session_binding_enabled",
    "registration_email_blacklist",
    "registration_email_suffix_whitelist",
    "registration_email_domain_quota_enabled",
    "backend_mode_enabled",
    "turnstile_enabled",
    "tencent_captcha_enabled",
    "aliyun_captcha_enabled",
    "email_verify_enabled",
    "force_email_on_third_party_signup",
    "invitation_code_enabled",
    "default_balance",
    "default_concurrency",
    "default_subscriptions",
    "default_platform_quotas",
    LINUXDO.subscriptions,
    LINUXDO.quotas,
    SWITCH,
    BALANCE,
    CONCURRENCY,
];

pub(super) struct Staged {
    pub(super) user_id: i64,
    rows: Vec<Setting>,
}
impl Staged {
    fn get(&self, key: &str) -> Option<&str> {
        self.rows
            .iter()
            .find(|r| r.key() == key)
            .map(Setting::value)
    }
    async fn recheck(&self, tx: &deadpool_postgres::Transaction<'_>) -> Result<(), ProfileError> {
        // Lock existing rows in key order. A separate READ COMMITTED statement
        // after any wait also compares absent keys with the original snapshot.
        tx.query(
            "SELECT key FROM public.settings WHERE key=ANY($1::text[]) ORDER BY key FOR SHARE",
            &[&KEYS],
        )
        .await
        .map_err(read_error)?;
        let values: Vec<_> = KEYS.iter().map(|key| self.get(key)).collect();
        check_staged_settings(tx, KEYS, &values).await?;
        Ok(())
    }
}

impl LockedCreation<'_, '_> {
    pub(super) async fn stage_signup(
        self,
        hash: &str,
        invitation: Option<Invitation<'_>>,
        quota: Option<DomainQuota>,
        choice: LinuxDoFixtureChoice,
        address_policy: &crate::settings::SettingsValues,
    ) -> Result<Staged, ProfileError> {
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
        for key in [
            "registration_email_blacklist",
            "registration_email_suffix_whitelist",
            "registration_email_domain_quota_enabled",
        ] {
            if value(key) != address_policy.get(key) {
                return Err(RegistrationError::SettingsChanged.into());
            }
        }
        // Comparing snapshots does not authorize an address. Repeat the same
        // bounded policy and require the matching domain capability on exception.
        let outside = unmet_suffix_allowlist(address_policy, self.request.email)
            .map_err(|_| RegistrationError::InvalidInput)?
            .is_some();
        if outside != quota.is_some()
            || (outside && value("registration_email_domain_quota_enabled") != Some("true"))
        {
            return Err(RegistrationError::InvalidInput.into());
        }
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
            return Err(ProfileError::CredentialsChanged);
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
        edits
            .insert_choice_identity(tx, receipt, NewIdentityOwner::Signup(user))
            .await?;
        edits.apply_avatar(tx, user).await?;
        if !receipt.live() {
            return Err(ProfileError::CredentialsChanged);
        }
        Ok(Staged {
            user_id: user,
            rows,
        })
    }
}

impl LocalStore {
    /// Prepare only private, Drop-reversible state. Neither callback may
    /// publish credentials or perform I/O. `ready` checks the reservation and
    /// mailbox proof again after all waits. The value escapes only after COMMIT.
    pub async fn complete_linuxdo_fixture_signup<T>(
        &self,
        signup: LinuxDoFixtureSignup<'_>,
        safe: impl FnOnce(&str, &str, &str) -> bool,
        prepare: impl FnOnce(&Identity, bool) -> Option<T>,
        ready: impl FnOnce(&T) -> bool,
    ) -> Result<(T, Identity), ProfileError> {
        let LinuxDoFixtureSignup {
            receipt,
            token,
            browser,
            email,
            password_hash,
            affiliate_code,
            invitation,
            quota,
            address_policy,
            choice,
        } = signup;
        let request = CreationRequest::new(receipt, token, browser, email)?;
        if password_hash.len() != 60 || password_hash.contains('\0') {
            return Err(RegistrationError::InvalidInput.into());
        }
        let ((held, user, staged, promo), lease, _admitted) = self
            .identity_write_retained(async move |tx| {
                let mut locked = request.lock(tx, safe).await?;
                let promo = locked.promo.take();
                let staged = locked
                    .stage_signup(password_hash, invitation, quota, choice, address_policy)
                    .await?;
                // Only commit an owner the existing mock login can actually resolve.
                super::super::super::lock_user(tx, Some(staged.user_id), "")
                    .await?
                    .ok_or(ProfileError::Missing)?;
                let user = read_identity_row(tx, staged.user_id).await?;
                if user.role != "user"
                    || user.status != "active"
                    || user.totp_enabled
                    || user.signup_source != "linuxdo"
                    || user.email != email
                {
                    return Err(ProfileError::CredentialsChanged);
                }
                let bound = staged.get("session_binding_enabled") == Some("true");
                let held = prepare(&user, bound).ok_or(ProfileError::Store(StoreError::Busy))?;
                staged.recheck(tx).await?;
                if !pending_logout::consume_locked(tx, receipt.session).await?
                    || !receipt.live()
                    || !ready(&held)
                {
                    // Returning Ok(None) here would commit the user and the claim.
                    return Err(ProfileError::CredentialsChanged);
                }
                Ok((held, user, staged, promo))
            })
            .await?;
        // Use the exact settings snapshot accepted by the final row check.
        // Keep credentials private while optional stages run outside the tx.
        let settings: Vec<_> = KEYS.iter().map(|&key| (key, staged.get(key))).collect();
        let mut slot = Some(lease);
        self.apply_signup_defaults(&mut slot, user.id, &settings, &LINUXDO)
            .await;
        // Login must use the exact identity used to prepare the pair. A later
        // promo read must not silently switch to changed credentials.
        let _ = self
            .apply_signup_rewards(&mut slot, user.id, affiliate_code, promo.as_deref())
            .await;
        Ok((held, user))
    }
}
