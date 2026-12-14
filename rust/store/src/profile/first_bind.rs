//! Shared first-bind grant for explicit bindings and eligible email login recovery.
//! This is not a signup grant. Never award a newly backfilled identity.
use super::{Identity, ProfileError, read_error};
use crate::{
    registration::{assign_first_bind, configure_transaction},
    settings::{SettingsError, SettingsLimits, read_rows},
};
use deadpool_postgres::Object;
use std::time::Duration;

pub(super) enum Source {
    Email,
    LinuxDo,
}

impl Source {
    fn name(&self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::LinuxDo => "linuxdo",
        }
    }
}

// Go parses absent / malformed provider fields as 0 and 5. Only a negative
// balance or nonpositive concurrency inherits the corresponding global value.
pub(super) fn amounts<'a>(
    get: impl Fn(&str) -> &'a str,
    balance_key: &str,
    concurrency_key: &str,
) -> (f64, i64) {
    let balance = get(balance_key)
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    let concurrency = get(concurrency_key).trim().parse::<i64>().unwrap_or(5);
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
    match apply(&tx, user.id, timezone, Source::Email).await {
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
    source: Source,
) -> Result<(), ProfileError> {
    apply_with_snapshot(tx, user_id, timezone, source)
        .await
        .map(drop)
}

// Keep exactly what the grant used, including absent fallback keys. Do not
// reread a second, possibly different policy to construct the snapshot.
pub(super) struct GrantSnapshot {
    keys: Vec<String>,
    rows: Vec<crate::settings::Setting>,
}
impl GrantSnapshot {
    pub(super) async fn recheck(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
    ) -> Result<(), ProfileError> {
        let keys: Vec<_> = self.keys.iter().map(String::as_str).collect();
        let values: Vec<_> = keys
            .iter()
            .map(|key| {
                self.rows
                    .iter()
                    .find(|r| r.key() == *key)
                    .map(|r| r.value())
            })
            .collect();
        tx.query(
            "SELECT key FROM public.settings WHERE key=ANY($1::text[]) ORDER BY key FOR SHARE",
            &[&keys],
        )
        .await
        .map_err(read_error)?;
        crate::registration::check_staged_settings(tx, &keys, &values).await?;
        Ok(())
    }
}

pub(super) async fn apply_with_snapshot(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    timezone: &str,
    source: Source,
) -> Result<GrantSnapshot, ProfileError> {
    let provider = source.name();
    let key = |suffix: &str| format!("auth_source_default_{provider}_{suffix}");
    let enabled = key("grant_on_first_bind");
    let balance_key = key("balance");
    let concurrency_key = key("concurrency");
    let subscriptions = key("subscriptions");
    let keys: &[&str] = &[
        &enabled,
        &balance_key,
        &concurrency_key,
        &subscriptions,
        "default_balance",
        "default_concurrency",
        "default_subscriptions",
    ];
    let limits = SettingsLimits {
        value_bytes: 64 * 1024,
        query_rows: keys.len(),
        ..Default::default()
    };
    let rows = read_rows(tx, limits, Some(keys))
        .await
        .map_err(|e| match e {
            SettingsError::Store(e) => ProfileError::Store(e),
            _ => ProfileError::DataLimit,
        })?;
    let snapshot = GrantSnapshot {
        keys: keys.iter().map(|v| (*v).to_owned()).collect(),
        rows,
    };
    let rows = &snapshot.rows;
    let get = |key: &str| {
        rows.iter()
            .find(|r| r.key() == key)
            .map_or("", |r| r.value())
    };
    if get(&enabled) != "true" {
        return Ok(snapshot);
    }
    let claimed = tx
        .execute(
            "INSERT INTO public.user_provider_default_grants(user_id,provider_type,grant_reason)
             VALUES($1,$2,'first_bind') ON CONFLICT(user_id,provider_type,grant_reason) DO NOTHING",
            &[&user_id, &provider],
        )
        .await
        .map_err(read_error)?;
    if claimed == 0 {
        return Ok(snapshot);
    }
    let (balance, concurrency) = amounts(get, &balance_key, &concurrency_key);
    tx.execute(
        "UPDATE public.users SET balance=balance+$2::text::numeric,
           concurrency=concurrency+$3::bigint, updated_at=now() WHERE id=$1",
        &[&user_id, &format!("{balance:.8}"), &concurrency],
    )
    .await
    .map_err(read_error)?;
    let settings: Vec<_> = rows.iter().map(|r| (r.key(), Some(r.value()))).collect();
    if !assign_first_bind(tx, user_id, &settings, timezone, &subscriptions).await? {
        return Err(ProfileError::GrantUnavailable);
    }
    Ok(snapshot)
}
