//! Transactional creation of password accounts in the existing Go schema.
use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error,
    identity::{Identity, IdentityError, normalize_email, read_identity_row},
};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    #[error("email already exists")]
    ExistingEmail,
    #[error("registration settings changed")]
    SettingsChanged,
    #[error("unsupported account input")]
    InvalidInput,
    #[error("registration outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub struct PasswordRegistration<'a> {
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

impl LocalStore {
    pub async fn registration_email_exists(&self, email: &str) -> Result<bool, RegistrationError> {
        if email.is_empty() || email.len() > 1020 || email.contains('\0') {
            return Err(RegistrationError::InvalidInput);
        }
        let _admitted = self.admission.try_acquire().map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let client = lease.object.as_mut().expect("owned until drop");
        let exists = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(database_error)?;
            configure_transaction(&tx, self.limits.statement_timeout).await?;
            let exists =
                existing_inbox(&tx, &normalize_email(email), &registration_inbox(email)).await?;
            tx.commit().await.map_err(database_error)?;
            Ok::<_, RegistrationError>(exists)
        })
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(exists)
    }

    pub async fn create_password_account(
        &self,
        input: PasswordRegistration<'_>,
    ) -> Result<Identity, RegistrationError> {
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
        let _admitted = self.admission.try_acquire().map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            create_account(
                lease.object.as_mut().expect("owned until drop"),
                input,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)?;
        if result.is_ok()
            || matches!(
                &result,
                Err(RegistrationError::ExistingEmail | RegistrationError::SettingsChanged)
            )
        {
            lease.clean = true;
        }
        result
    }
}

async fn configure_transaction(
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

async fn create_account(
    client: &mut deadpool_postgres::Object,
    input: PasswordRegistration<'_>,
    statement_timeout: Duration,
) -> Result<Identity, RegistrationError> {
    let tx = client.transaction().await.map_err(database_error)?;
    configure_transaction(&tx, statement_timeout).await?;
    let normalized = normalize_email(input.email);
    let inbox = registration_inbox(input.email);
    // Key names and lexical lock order match Go, including for a concurrent legacy writer.
    for key in [
        format!("users:email-alias-identity:{inbox}"),
        format!("users:normalized-email:{normalized}"),
    ] {
        let lock_id = key.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        }) as i64;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&lock_id])
            .await
            .map_err(database_error)?;
    }
    if existing_inbox(&tx, &normalized, &inbox).await? {
        tx.rollback().await.map_err(database_error)?;
        return Err(RegistrationError::ExistingEmail);
    }
    let (keys, values): (Vec<_>, Vec<_>) = input.settings.iter().copied().unzip();
    let row = tx.query_opt(
        "INSERT INTO public.users (email,password_hash,role,status,balance,concurrency,rpm_limit,
                                  signup_source,last_login_at,last_active_at)
         SELECT $1,$2,'user','active',$3::text::numeric,$4,$5,'email',statement_timestamp(),statement_timestamp()
         WHERE NOT EXISTS (
             SELECT 1 FROM unnest($6::text[],$7::text[]) AS expected(key,value)
             LEFT JOIN public.settings actual ON actual.key=expected.key
             WHERE actual.value IS DISTINCT FROM expected.value
         )
         ON CONFLICT (email) WHERE deleted_at IS NULL DO NOTHING RETURNING id",
        &[&input.email, &input.password_hash, &input.balance, &input.concurrency, &input.rpm_limit, &keys, &values],
    ).await.map_err(database_error)?;
    let Some(row) = row else {
        let exists = existing_inbox(&tx, &normalized, &inbox).await?;
        tx.rollback().await.map_err(database_error)?;
        return Err(if exists {
            RegistrationError::ExistingEmail
        } else {
            RegistrationError::SettingsChanged
        });
    };
    let user = read_identity_row(&tx, row.try_get(0).map_err(database_error)?).await?;
    tx.commit()
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)?;
    Ok(user)
}

async fn existing_inbox(
    tx: &deadpool_postgres::Transaction<'_>,
    normalized: &str,
    inbox: &str,
) -> Result<bool, RegistrationError> {
    let exact: bool = tx.query_one(
        "SELECT EXISTS (SELECT 1 FROM public.users WHERE deleted_at IS NULL AND lower(trim(email))=$1)",
        &[&normalized],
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
            "SELECT email FROM public.users WHERE deleted_at IS NULL
             AND (replace(lower(trim(email)),'.','')=$1 OR replace(lower(trim(email)),'.','') LIKE $2)
             LIMIT 51",
            &[&exact, &tagged],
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
