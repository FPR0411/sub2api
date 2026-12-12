//! Shared first-bind grant for explicit email binding and eligible login recovery.
//! This is not a signup grant. Never award a newly backfilled identity.
use super::{Identity, ProfileError, read_error};
use crate::{
    registration::{assign_first_bind, configure_transaction},
    settings::{SettingsError, SettingsLimits, read_rows},
};
use deadpool_postgres::Object;
use std::time::Duration;

const ENABLED: &str = "auth_source_default_email_grant_on_first_bind";
const KEYS: &[&str] = &[
    ENABLED,
    "default_balance",
    "default_concurrency",
    "default_subscriptions",
    "auth_source_default_email_balance",
    "auth_source_default_email_concurrency",
    "auth_source_default_email_subscriptions",
];

// Go parses absent / malformed provider fields as 0 and 5. Only a negative
// balance or nonpositive concurrency inherits the corresponding global value.
fn amounts<'a>(get: impl Fn(&str) -> &'a str) -> (f64, i64) {
    let balance = get("auth_source_default_email_balance")
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    let concurrency = get("auth_source_default_email_concurrency")
        .trim()
        .parse::<i64>()
        .unwrap_or(5);
    let balance = if balance >= 0.0 {
        balance
    } else {
        get("default_balance")
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(0.0)
    };
    let concurrency = if concurrency > 0 {
        concurrency
    } else {
        get("default_concurrency")
            .parse::<i64>()
            .ok()
            .filter(|v| *v > 0)
            .unwrap_or(5)
    };
    (balance, concurrency)
}

pub(super) async fn grant(
    client: &mut Object,
    user: &Identity,
    subject: &str,
    source: &str,
    timezone: &str,
    statement_timeout: Duration,
) -> Result<(), ProfileError> {
    let tx = client.transaction().await.map_err(read_error)?;
    configure_transaction(&tx, statement_timeout).await?;
    // Login activity has already committed. Recheck credentials and ownership
    // and hold both rows through the additive writes. The unique grant key is
    // authoritative even if another service granted after this statement began.
    let eligible = tx.query_opt(
        "SELECT 1 FROM public.users u JOIN public.auth_identities i ON i.user_id=u.id
         WHERE u.id=$1 AND u.email=$2 AND u.password_hash=$3 AND u.status='active' AND u.deleted_at IS NULL
           AND i.provider_type='email' AND i.provider_key='email' AND i.provider_subject=$4
           AND i.metadata->>'source'=$5
           AND NOT EXISTS (SELECT 1 FROM public.user_provider_default_grants
                           WHERE user_id=u.id AND provider_type='email' AND grant_reason='first_bind')
         FOR UPDATE OF u,i",
        &[&user.id, &user.email, &user.password_hash.expose_secret(), &subject, &source],
    ).await.map_err(read_error)?;
    if eligible.is_none() {
        return tx.rollback().await.map_err(read_error);
    }
    match apply(&tx, user.id, timezone).await {
        Err(ProfileError::GrantUnavailable) => {
            tx.rollback().await.map_err(read_error)?;
            eprintln!("Rolled back email first-bind defaults: unavailable subscription group");
            Ok(())
        }
        Err(e) => Err(e),
        Ok(()) => tx.commit().await.map_err(|_| ProfileError::OutcomeUnknown),
    }
}

// The caller holds the user row lock and owns the entire transaction.
// No grant on a disabled switch or a prior claim is a successful no-op.
pub(super) async fn apply(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    timezone: &str,
) -> Result<(), ProfileError> {
    let limits = SettingsLimits {
        value_bytes: 64 * 1024,
        query_rows: KEYS.len(),
        ..Default::default()
    };
    let rows = read_rows(tx, limits, Some(KEYS))
        .await
        .map_err(|e| match e {
            SettingsError::Store(e) => ProfileError::Store(e),
            _ => ProfileError::DataLimit,
        })?;
    let get = |key: &str| {
        rows.iter()
            .find(|r| r.key() == key)
            .map_or("", |r| r.value())
    };
    if get(ENABLED) != "true" {
        return Ok(());
    }
    let claimed = tx.execute(
        "INSERT INTO public.user_provider_default_grants(user_id,provider_type,grant_reason)
         VALUES($1,'email','first_bind') ON CONFLICT(user_id,provider_type,grant_reason) DO NOTHING",
        &[&user_id],
    ).await.map_err(read_error)?;
    if claimed == 0 {
        return Ok(());
    }
    let (balance, concurrency) = amounts(get);
    tx.execute(
        "UPDATE public.users SET balance=balance+$2::text::numeric,
           concurrency=concurrency+$3::bigint, updated_at=now() WHERE id=$1",
        &[&user_id, &format!("{balance:.8}"), &concurrency],
    )
    .await
    .map_err(read_error)?;
    let settings: Vec<_> = rows.iter().map(|r| (r.key(), Some(r.value()))).collect();
    if !assign_first_bind(tx, user_id, &settings, timezone).await? {
        return Err(ProfileError::GrantUnavailable);
    }
    Ok(())
}
