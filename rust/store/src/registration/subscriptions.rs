//! Shared subscription terms. Signup is best-effort per term; first bind is atomic.
use super::{RegistrationError, configure_transaction, database_error, signup_setting};
use serde_json::Value;
use std::time::Duration;

struct Term {
    group_id: i64,
    days: i32,
}

// Match parseDefaultSubscriptions. A type error invalidates the whole list.
// Zero-valued fields simply exclude their entry. Keep the order for renewals.
fn parse(raw: &str) -> Option<Vec<Term>> {
    let entries = serde_json::from_str::<Value>(raw).ok()?;
    let mut terms = Vec::new();
    for entry in entries.as_array()? {
        if entry.is_null() {
            continue;
        }
        let (mut group_id, mut days) = (0, 0);
        for (key, value) in entry.as_object()? {
            if value.is_null() {
                continue;
            }
            if key.eq_ignore_ascii_case("group_id") {
                group_id = value.as_i64()?;
            } else if key.eq_ignore_ascii_case("validity_days") {
                days = value.as_i64()?;
            }
        }
        if group_id > 0 && days > 0 {
            terms.push(Term {
                group_id,
                days: days.min(36_500) as i32,
            });
        }
    }
    Some(terms)
}

fn selected(settings: &[(&str, Option<&str>)], provider_key: Option<&str>) -> Vec<Term> {
    if let Some(key) = provider_key
        && let Some(terms) = parse(signup_setting(settings, key))
        && !terms.is_empty()
    {
        return terms;
    }
    parse(signup_setting(settings, "default_subscriptions")).unwrap_or_default()
}

pub(super) async fn assign(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    settings: &[(&str, Option<&str>)],
    timezone: &str,
    statement_timeout: Duration,
) -> Result<(), RegistrationError> {
    // The caller bounds both settings bytes and total elapsed time. Never retry
    // an uncertain commit: a repeated group extends the previous subscription.
    let email = signup_setting(settings, "auth_source_default_email_grant_on_signup") == "true";
    for term in selected(
        settings,
        email.then_some("auth_source_default_email_subscriptions"),
    ) {
        let tx = client.transaction().await.map_err(database_error)?;
        configure_transaction(&tx, statement_timeout).await?;
        tx.query_one("SELECT set_config('TimeZone',$1,true)", &[&timezone])
            .await
            .map_err(database_error)?;
        match tx
            .execute(
                ASSIGN,
                &[
                    &user_id,
                    &term.group_id,
                    &term.days,
                    &"auto assigned by signup defaults",
                ],
            )
            .await
        {
            Ok(count) => {
                tx.commit()
                    .await
                    .map_err(|_| RegistrationError::OutcomeUnknown)?;
                if count == 0 {
                    eprintln!("Skipping unavailable signup subscription group");
                }
            }
            Err(_) => {
                tx.rollback().await.map_err(database_error)?;
                eprintln!("Unable to assign signup subscription");
            }
        }
    }
    Ok(())
}

/// Unlike signup, one missing group invalidates the whole first-bind grant.
/// The caller must roll back on false as well as on database errors.
pub(crate) async fn assign_first_bind(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i64,
    settings: &[(&str, Option<&str>)],
    timezone: &str,
    subscriptions_key: &str,
) -> Result<bool, crate::StoreError> {
    let terms = selected(settings, Some(subscriptions_key));
    if terms.is_empty() {
        return Ok(true);
    }
    tx.query_one("SELECT set_config('TimeZone',$1,true)", &[&timezone])
        .await
        .map_err(database_error)?;
    for term in terms {
        let n = tx
            .execute(
                ASSIGN,
                &[
                    &user_id,
                    &term.group_id,
                    &term.days,
                    &"auto assigned by first bind defaults",
                ],
            )
            .await
            .map_err(database_error)?;
        if n != 1 {
            return Ok(false);
        }
    }
    Ok(true)
}

// The session-local time zone gives calendar-day arithmetic across DST.
// A live renewal preserves usage. Restart expired terms with fresh windows.
const ASSIGN: &str = r#"
INSERT INTO public.user_subscriptions AS current_sub
    (user_id, group_id, starts_at, expires_at, status, assigned_at, notes)
SELECT $1, g.id, now(),
       LEAST(now() + make_interval(days => $3), timestamptz '2099-12-31 23:59:59+00'),
       'active', now(), $4::text
FROM public.groups g
WHERE g.id = $2 AND g.deleted_at IS NULL AND g.subscription_type = 'subscription'
ON CONFLICT (user_id, group_id) WHERE deleted_at IS NULL DO UPDATE SET
    starts_at = CASE WHEN current_sub.expires_at <= now() THEN now() ELSE current_sub.starts_at END,
    expires_at = LEAST(GREATEST(current_sub.expires_at, now()) + make_interval(days => $3),
                       timestamptz '2099-12-31 23:59:59+00'),
    status = 'active',
    daily_window_start = CASE WHEN current_sub.expires_at <= now() THEN date_trunc('day', now()) ELSE current_sub.daily_window_start END,
    weekly_window_start = CASE WHEN current_sub.expires_at <= now() THEN now() ELSE current_sub.weekly_window_start END,
    monthly_window_start = CASE WHEN current_sub.expires_at <= now() THEN now() ELSE current_sub.monthly_window_start END,
    daily_usage_usd = CASE WHEN current_sub.expires_at <= now() THEN 0 ELSE current_sub.daily_usage_usd END,
    weekly_usage_usd = CASE WHEN current_sub.expires_at <= now() THEN 0 ELSE current_sub.weekly_usage_usd END,
    monthly_usage_usd = CASE WHEN current_sub.expires_at <= now() THEN 0 ELSE current_sub.monthly_usage_usd END,
    notes = concat_ws(E'\n', NULLIF(current_sub.notes, ''), EXCLUDED.notes),
    updated_at = now()
"#;
