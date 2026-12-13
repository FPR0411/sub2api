//! Transactional creation of password accounts in the existing Go schema.
mod address;
pub use address::{AddressError, normalize_registration_suffixes, unmet_suffix_allowlist};
mod affiliate;
mod domain;
mod platform_quotas;
mod promo;
#[cfg(test)]
pub(crate) mod staging_tests;
mod subscriptions;

pub use promo::PromoStatus;
pub(crate) use subscriptions::assign_first_bind;

use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error,
    identity::{Identity, IdentityError, normalize_email, read_identity_row},
};
use std::time::Duration;

// These keys are selected by the trusted signup path, never from the request.
// First-bind grants have a different switch and transaction contract.
pub(crate) struct SignupKeys {
    pub(crate) enabled: &'static str,
    pub(crate) subscriptions: &'static str,
    pub(crate) quotas: &'static str,
}
const EMAIL: SignupKeys = SignupKeys {
    enabled: "auth_source_default_email_grant_on_signup",
    subscriptions: "auth_source_default_email_subscriptions",
    quotas: "auth_source_default_email_platform_quotas",
};
pub(crate) const LINUXDO: SignupKeys = SignupKeys {
    enabled: "auth_source_default_linuxdo_grant_on_signup",
    subscriptions: "auth_source_default_linuxdo_subscriptions",
    quotas: "auth_source_default_linuxdo_platform_quotas",
};

fn signup_setting<'a>(settings: &[(&str, Option<&'a str>)], key: &str) -> &'a str {
    settings
        .iter()
        .find(|(name, _)| *name == key)
        .and_then(|(_, value)| *value)
        .unwrap_or_default()
}

#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    #[error("email already exists")]
    ExistingEmail,
    #[error("registration domain already in use")]
    DomainLimit,
    #[error("invalid or used invitation code")]
    InvalidInvitation,
    #[error("registration settings changed")]
    SettingsChanged,
    #[error("unsupported account input")]
    InvalidInput,
    #[error("could not allocate affiliate code")]
    AffiliateCodeUnavailable,
    #[error("registration outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A preflight is not a reservation. Bind both the original row and exact code
/// so deletion, replacement or concurrent consumption cannot change the claim.
pub struct Invitation<'a> {
    id: i64,
    code: &'a str,
}

pub enum InvitationStatus<'a> {
    NotFound,
    WrongType,
    NotUnused,
    PastDeadline,
    Available(Invitation<'a>),
}

/// Only non-allowlisted registrations with the quota switch enabled carry a key.
/// The unlocked read is advisory; creation rechecks it after locking this domain.
pub struct DomainQuota(String);

pub struct PasswordRegistration<'a> {
    pub invitation: Option<Invitation<'a>>,
    pub promo_code: Option<&'a str>,
    pub affiliate_code: Option<&'a str>,
    pub domain_quota: Option<DomainQuota>,
    pub email: &'a str,
    pub password_hash: &'a str,
    pub balance: &'a str,
    pub concurrency: i32,
    pub rpm_limit: i32,
    pub settings: &'a [(&'a str, Option<&'a str>)],
}

/// Inbox normalization affects registration lookup and locking. The account stores the original address.
pub fn registration_inbox(email: &str) -> String {
    let normalized = normalize_email(email);
    let Some((local, domain)) = normalized.split_once('@') else {
        return normalized;
    };
    let domain = domain.trim_end_matches('.');
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return normalized;
    }
    let local = match local.find('+') {
        Some(index) if index > 0 => &local[..index],
        _ => local,
    };
    if matches!(domain, "gmail.com" | "googlemail.com") {
        let without_dots = local.replace('.', "");
        let local = if without_dots.is_empty() {
            local
        } else {
            &without_dots
        };
        return format!("{local}@gmail.com");
    }
    format!("{local}@{domain}")
}

fn registration_domain(email: &str) -> Result<String, RegistrationError> {
    if email.len() > 1020 || email.contains('\0') {
        return Err(RegistrationError::InvalidInput);
    }
    let normalized = normalize_email(email);
    let (local, domain) = normalized
        .split_once('@')
        .ok_or(RegistrationError::InvalidInput)?;
    let domain = domain.trim_end_matches('.');
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(RegistrationError::InvalidInput);
    }
    Ok(domain::registrable_domain(domain).to_owned())
}

#[test]
fn registration_domain_matches_go_public_suffix_rules() {
    // Go's lookup table is ASCII (including punycode). It does not IDNA-encode
    // the input before looking up an email's domain.
    for (address, expected) in [
        ("x@deep.child.公司.cn", "公司.cn"),
        ("x@deep.child.xn--55qx5d.cn", "child.xn--55qx5d.cn"),
        ("x@deep.child.aéroport.ci", "aéroport.ci"),
        ("x@deep.学校.ORG.UK.", "学校.org.uk"),
        ("x@a.b.github.io", "b.github.io"),
        ("x@www.city.kawasaki.jp", "city.kawasaki.jp"),
        ("x@team.example.co.uk", "example.co.uk"),
        ("x@192.0.2.10", "192.0.2.10"),
        ("x@sub.example.invalid", "example.invalid"),
    ] {
        assert_eq!(registration_domain(address).unwrap(), expected, "{address}");
    }
}

async fn domain_in_use(
    tx: &deadpool_postgres::Transaction<'_>,
    domain: &str,
) -> Result<bool, RegistrationError> {
    let escaped = domain
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_");
    let exact = format!("%@{escaped}");
    let children = format!("%@%.{escaped}");
    let row = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM public.users WHERE deleted_at IS NULL
         AND (rtrim(lower(trim(email)), '.') LIKE $1 ESCAPE '!'
           OR rtrim(lower(trim(email)), '.') LIKE $2 ESCAPE '!'))",
            &[&exact, &children],
        )
        .await
        .map_err(database_error)?;
    Ok(row.try_get(0).map_err(database_error)?)
}

impl LocalStore {
    pub async fn check_registration_domain(
        &self,
        email: &str,
    ) -> Result<DomainQuota, RegistrationError> {
        let domain = registration_domain(email)?;
        let taken = self
            .registration_read(async |tx| domain_in_use(tx, &domain).await)
            .await?;
        if taken {
            return Err(RegistrationError::DomainLimit);
        }
        Ok(DomainQuota(domain))
    }

    pub async fn registration_email_exists(&self, email: &str) -> Result<bool, RegistrationError> {
        if email.is_empty() || email.len() > 1020 || email.contains('\0') {
            return Err(RegistrationError::InvalidInput);
        }
        self.registration_read(async |tx| {
            existing_inbox(
                tx,
                &normalize_email(email),
                &registration_inbox(email),
                None,
            )
            .await
        })
        .await
    }

    /// Read-only preflight. The binding write must check ownership again
    /// under lock: a delivered message never reserves an address.
    pub async fn binding_email_conflicts(
        &self,
        owner: &Identity,
        email: &str,
    ) -> Result<bool, RegistrationError> {
        if email.is_empty() || email.len() > 255 || email.contains('\0') {
            return Err(RegistrationError::InvalidInput);
        }
        if registration_inbox(&owner.email) != registration_inbox(email) {
            return self.registration_email_exists(email).await;
        }
        // A variant of the current inbox is allowed unless its exact address
        // belongs to another live account (possible with legacy aliases).
        let normalized = normalize_email(email);
        self.registration_read(async |tx| {
            let row = tx
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM public.users WHERE deleted_at IS NULL
                     AND lower(trim(email))=$1 AND id<>$2)",
                    &[&normalized, &owner.id],
                )
                .await
                .map_err(database_error)?;
            Ok(row.try_get(0).map_err(database_error)?)
        })
        .await
    }

    pub async fn invitation_status<'a>(
        &self,
        code: &'a str,
    ) -> Result<InvitationStatus<'a>, RegistrationError> {
        // The original column is varchar(32); matching is case-sensitive and untrimmed.
        if code.is_empty() || code.contains('\0') || code.chars().take(33).count() > 32 {
            return Ok(InvitationStatus::NotFound);
        }
        self.registration_read(async move |tx| {
            let Some(row) = tx
                .query_opt(
                    "SELECT id,type='invitation',status='unused',
                        expires_at IS NOT NULL AND expires_at <= statement_timestamp()
                 FROM public.redeem_codes WHERE code=$1",
                    &[&code],
                )
                .await
                .map_err(database_error)?
            else {
                return Ok(InvitationStatus::NotFound);
            };
            if !row.try_get::<_, bool>(1).map_err(database_error)? {
                return Ok(InvitationStatus::WrongType);
            }
            if !row.try_get::<_, bool>(2).map_err(database_error)? {
                return Ok(InvitationStatus::NotUnused);
            }
            if row.try_get::<_, bool>(3).map_err(database_error)? {
                return Ok(InvitationStatus::PastDeadline);
            }
            Ok(InvitationStatus::Available(Invitation {
                id: row.try_get(0).map_err(database_error)?,
                code,
            }))
        })
        .await
    }

    // Called with the registration admission permit already held. Replacement
    // leases use the same permit, even with a one-connection pool.
    async fn registration_lease(&self) -> Result<QuarantinedClient, StoreError> {
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        Ok(QuarantinedClient {
            object: Some(object),
            clean: false,
        })
    }

    pub(crate) async fn registration_read<T>(
        &self,
        read: impl AsyncFnOnce(&deadpool_postgres::Transaction<'_>) -> Result<T, RegistrationError>,
    ) -> Result<T, RegistrationError> {
        let _admitted = self.admission.try_acquire().map_err(|_| StoreError::Busy)?;
        let mut lease = self.registration_lease().await?;
        let client = lease.object.as_mut().expect("owned until drop");
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(database_error)?;
            configure_transaction(&tx, self.limits.statement_timeout).await?;
            let result = read(&tx).await?;
            tx.commit().await.map_err(database_error)?;
            Ok::<_, RegistrationError>(result)
        })
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(result)
    }

    pub async fn create_password_account(
        &self,
        input: PasswordRegistration<'_>,
    ) -> Result<Identity, RegistrationError> {
        let checked = CheckedAccount::new(input)?;
        let _admitted = self.admission.try_acquire().map_err(|_| StoreError::Busy)?;
        let mut lease = self.registration_lease().await?;
        let settings = checked.input.settings;
        let affiliate_code = checked.input.affiliate_code;
        let promo_code = checked.input.promo_code;
        let client = lease.object.as_mut().expect("owned until drop");
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            create_account(client, checked, self.limits.statement_timeout),
        )
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)?;
        let user = match result {
            Ok(user) => user,
            Err(error) => {
                lease.clean = matches!(
                    error,
                    RegistrationError::ExistingEmail
                        | RegistrationError::DomainLimit
                        | RegistrationError::SettingsChanged
                        | RegistrationError::InvalidInvitation
                );
                return Err(error);
            }
        };
        // From here on the account and invitation are committed. The same
        // admission permit covers all the optional stages, in Go signup order.
        let mut slot = Some(lease);
        let id = user.id;
        self.apply_signup_defaults(&mut slot, id, settings, &EMAIL)
            .await;
        Ok(self
            .apply_signup_rewards(&mut slot, id, affiliate_code, promo_code)
            .await
            .unwrap_or(user))
    }

    /// Only after account commit. A referral is supplied by the registrant;
    /// OAuth promo credit must instead come from the locked pending state.
    /// An optional failure never retries the preceding stage or registration.
    pub(crate) async fn apply_signup_rewards(
        &self,
        slot: &mut Option<QuarantinedClient>,
        id: i64,
        affiliate_code: Option<&str>,
        promo_code: Option<&str>,
    ) -> Option<Identity> {
        let statement = self.limits.statement_timeout;
        let affiliate_code = affiliate_code.and_then(affiliate::normalize);
        let profile = self
            .signup_stage(slot, "affiliate profile", async |client| {
                affiliate::initialize(client, id, statement).await
            })
            .await;
        if let (Some(()), Some(code)) = (profile, affiliate_code) {
            self.signup_stage(slot, "inviter binding", async |client| {
                affiliate::bind(client, id, &code, statement).await
            })
            .await;
        }
        let code = promo_code.map(str::trim).filter(|s| !s.is_empty())?;
        self.signup_stage(slot, "promo credit", async |client| {
            promo::apply(client, id, code, statement).await
        })
        .await
        .flatten()
    }

    /// Only for a confirmed, newly committed user. Keep the caller's admission
    /// permit and reuse its clean connection. Each optional stage is bounded
    /// and attempted once; never turn a failed grant into a registration retry.
    pub(crate) async fn apply_signup_defaults(
        &self,
        slot: &mut Option<QuarantinedClient>,
        id: i64,
        settings: &[(&str, Option<&str>)],
        source: &SignupKeys,
    ) {
        let enabled = signup_setting(settings, source.enabled) == "true";
        let statement = self.limits.statement_timeout;
        self.signup_stage(slot, "subscriptions", async |client| {
            subscriptions::assign(
                client,
                id,
                settings,
                enabled.then_some(source.subscriptions),
                self.server_timezone(),
                statement,
            )
            .await
        })
        .await;
        self.signup_stage(slot, "platform quota snapshot", async |client| {
            platform_quotas::persist(
                client,
                id,
                settings,
                enabled.then_some(source.quotas),
                statement,
            )
            .await
        })
        .await;
    }

    // Only a confirmed commit or rollback permits reuse. Dropping a failed
    // lease here frees the pool slot even when the pool has only one connection.
    async fn signup_stage<T>(
        &self,
        slot: &mut Option<QuarantinedClient>,
        name: &'static str,
        run: impl AsyncFnOnce(&mut deadpool_postgres::Object) -> Result<T, RegistrationError>,
    ) -> Option<T> {
        let mut lease = match slot.take() {
            Some(lease) => lease,
            None => self
                .registration_lease()
                .await
                .map_err(|_| {
                    eprintln!("Unable to acquire a connection for signup {name}");
                })
                .ok()?,
        };
        lease.clean = false;
        let client = lease.object.as_mut().expect("owned until drop");
        match tokio::time::timeout(self.limits.operation_timeout, run(client)).await {
            Ok(Ok(value)) => {
                lease.clean = true;
                *slot = Some(lease);
                Some(value)
            }
            _ => {
                eprintln!("Unable to confirm signup {name}");
                None
            }
        }
    }
}

pub(crate) async fn configure_transaction(
    tx: &deadpool_postgres::Transaction<'_>,
    statement_timeout: Duration,
) -> Result<(), StoreError> {
    tx.batch_execute(&format!(
        "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
        statement_timeout.as_millis(),
    ))
    .await
    .map_err(database_error)
}

pub(crate) async fn lock_email_keys(
    tx: &deadpool_postgres::Transaction<'_>,
    normalized: &str,
    inbox: &str,
    domain: Option<&str>,
) -> Result<(), StoreError> {
    // Key names and lexical lock order match Go, including for a concurrent legacy writer.
    let locks = [
        format!("users:email-alias-identity:{inbox}"),
        format!("users:normalized-email:{normalized}"),
    ];
    for key in locks
        .into_iter()
        .chain(domain.map(|d| format!("users:registration-email-domain:{d}")))
    {
        let lock_id = key.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        }) as i64;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&lock_id])
            .await
            .map_err(database_error)?;
    }
    Ok(())
}

/// Validate before admission. A caller composing a larger transaction must
/// pass the same bounded input and domain capability as password signup.
pub(crate) struct CheckedAccount<'a> {
    source: &'static str,
    input: PasswordRegistration<'a>,
}
impl<'a> CheckedAccount<'a> {
    pub(crate) fn new(input: PasswordRegistration<'a>) -> Result<Self, RegistrationError> {
        if let Some(quota) = &input.domain_quota
            && quota.0 != registration_domain(input.email)?
        {
            return Err(RegistrationError::InvalidInput);
        }
        if input.email.is_empty()
            || input.email.len() > 1020
            || input.email.contains('\0')
            || input.password_hash.len() != 60
            || input.balance.len() > 48
            || input.concurrency <= 0
            || input.rpm_limit < 0
            || input.settings.len() > 32
            || input.settings.iter().any(|(key, value)| {
                key.len() > 100 || value.is_some_and(|value| value.len() > 65536)
            })
        {
            return Err(RegistrationError::InvalidInput);
        }
        Ok(Self {
            input,
            source: "email",
        })
    }
    // Only the guarded fixture path may select this alternate source.
    pub(crate) fn linuxdo(input: PasswordRegistration<'a>) -> Result<Self, RegistrationError> {
        let mut checked = Self::new(input)?;
        checked.source = "linuxdo";
        Ok(checked)
    }
}

async fn create_account(
    client: &mut deadpool_postgres::Object,
    checked: CheckedAccount<'_>,
    statement_timeout: Duration,
) -> Result<Identity, RegistrationError> {
    let tx = client
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
        .start()
        .await
        .map_err(database_error)?;
    configure_transaction(&tx, statement_timeout).await?;
    let user_id = match stage_account(&tx, checked).await {
        Ok(id) => id,
        Err(error) => {
            tx.rollback().await.map_err(database_error)?;
            return Err(error);
        }
    };
    let user = read_identity_row(&tx, user_id).await?;
    tx.commit()
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)?;
    Ok(user)
}

/// Stage the mailbox account and optional invitation under the caller's
/// READ COMMITTED transaction. Never commit here. Every error, including a
/// later provider binding failure, requires rollback of the whole unit.
/// No profile, token or post-commit signup effects are published here.
pub(crate) async fn stage_account(
    tx: &deadpool_postgres::Transaction<'_>,
    checked: CheckedAccount<'_>,
) -> Result<i64, RegistrationError> {
    let input = checked.input;
    let normalized = normalize_email(input.email);
    let inbox = registration_inbox(input.email);
    let domain = input.domain_quota.as_ref().map(|quota| quota.0.as_str());
    lock_email_keys(tx, &normalized, &inbox, domain).await?;
    // A separate statement under READ COMMITTED sees the previous lock
    // holder's committed signup. No invitation is consumed on rejection.
    if let Some(domain) = domain
        && domain_in_use(tx, domain).await?
    {
        return Err(RegistrationError::DomainLimit);
    }
    if existing_inbox(tx, &normalized, &inbox, None).await? {
        return Err(RegistrationError::ExistingEmail);
    }
    let (keys, values): (Vec<_>, Vec<_>) = input.settings.iter().copied().unzip();
    // Pending OAuth records activity only after successful completion.
    let row = tx.query_opt(
        "INSERT INTO public.users (email,password_hash,role,status,balance,concurrency,rpm_limit,
                                  signup_source,last_login_at,last_active_at)
         SELECT $1,$2,'user','active',$3::text::numeric,$4,$5,$8::text,
                CASE WHEN $8::text='email' THEN statement_timestamp() END,
                CASE WHEN $8::text='email' THEN statement_timestamp() END
         WHERE NOT EXISTS (
             SELECT 1 FROM unnest($6::text[],$7::text[]) AS expected(key,value)
             LEFT JOIN public.settings actual ON actual.key=expected.key
             WHERE actual.value IS DISTINCT FROM expected.value
         )
         ON CONFLICT (email) WHERE deleted_at IS NULL DO NOTHING RETURNING id",
        &[&input.email, &input.password_hash, &input.balance, &input.concurrency,
          &input.rpm_limit, &keys, &values, &checked.source],
    ).await.map_err(database_error)?;
    let Some(row) = row else {
        let exists = existing_inbox(tx, &normalized, &inbox, None).await?;
        return Err(if exists {
            RegistrationError::ExistingEmail
        } else {
            RegistrationError::SettingsChanged
        });
    };
    let user_id: i64 = row.try_get(0).map_err(database_error)?;
    if let Some(invitation) = input.invitation {
        // Do not hold an invitation lock while hashing. Concurrent writers that
        // lose the conditional update must roll back their new user as well.
        let affected = tx
            .execute(
                "UPDATE public.redeem_codes SET status='used',used_by=$3,used_at=clock_timestamp()
             WHERE id=$1 AND code=$2 AND type='invitation' AND status='unused'
             AND (expires_at IS NULL OR expires_at > clock_timestamp())",
                &[&invitation.id, &invitation.code, &user_id],
            )
            .await
            .map_err(database_error)?;
        if affected != 1 {
            return Err(RegistrationError::InvalidInvitation);
        }
        check_staged_settings(tx, &keys, &values).await?;
    }
    Ok(user_id)
}

// READ COMMITTED needs a fresh statement after the invitation lock wait.
pub(crate) async fn check_staged_settings(
    tx: &deadpool_postgres::Transaction<'_>,
    keys: &[&str],
    values: &[Option<&str>],
) -> Result<(), RegistrationError> {
    let changed = tx
        .query_opt(
            "SELECT 1 FROM unnest($1::text[],$2::text[]) AS expected(key,value)
         LEFT JOIN public.settings actual ON actual.key=expected.key
         WHERE actual.value IS DISTINCT FROM expected.value LIMIT 1",
            &[&keys, &values],
        )
        .await
        .map_err(database_error)?;
    if changed.is_some() {
        return Err(RegistrationError::SettingsChanged);
    }
    Ok(())
}

pub(crate) async fn existing_inbox(
    tx: &deadpool_postgres::Transaction<'_>,
    normalized: &str,
    inbox: &str,
    except_owner: Option<i64>,
) -> Result<bool, RegistrationError> {
    let exact: bool = tx.query_one(
        "SELECT EXISTS (SELECT 1 FROM public.users WHERE deleted_at IS NULL AND lower(trim(email))=$1
             AND id IS DISTINCT FROM $2::bigint)",
        &[&normalized, &except_owner],
    ).await.map_err(database_error)?.try_get(0).map_err(database_error)?;
    if exact {
        return Ok(true);
    }
    let Some((local, domain)) = inbox.split_once('@') else {
        return Err(RegistrationError::InvalidInput);
    };
    let probe = local.replace('.', "");
    if probe.is_empty() {
        return Ok(false);
    }
    let mut prefix = probe
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    prefix.push_str("+%@");
    let domains = if domain == "gmail.com" {
        &["gmail.com", "googlemail.com"][..]
    } else {
        &[domain][..]
    };
    for domain in domains {
        let domain = domain.replace('.', "");
        let exact = format!("{probe}@{domain}");
        let tagged = format!("{prefix}{domain}");
        let rows = tx.query(
            "SELECT email FROM public.users WHERE deleted_at IS NULL AND id IS DISTINCT FROM $3::bigint
             AND (replace(lower(trim(email)),'.','')=$1 OR replace(lower(trim(email)),'.','') LIKE $2)
             LIMIT 51",
            &[&exact, &tagged, &except_owner],
        ).await.map_err(database_error)?;
        for row in &rows {
            let email: &str = row.try_get(0).map_err(database_error)?;
            if registration_inbox(email) == inbox {
                return Ok(true);
            }
        }
        if rows.len() > 50 {
            return Err(RegistrationError::Store(StoreError::Busy));
        }
    }
    Ok(false)
}
