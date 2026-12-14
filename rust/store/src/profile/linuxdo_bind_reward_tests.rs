//! First bind is additive and atomic; exercise the same transaction as adoption.
use super::*;
use serde_json::json;
const NOTE: &str = "auto assigned by first bind defaults";
const SWITCH: &str = "auth_source_default_linuxdo_grant_on_first_bind";
const TERMS: &str = "auth_source_default_linuxdo_subscriptions";
async fn policy(tx: &Transaction<'_>, enabled: bool, fail: bool) -> i64 {
    let group: i64 = tx
        .query_one(
            "INSERT INTO public.groups(name,subscription_type,is_exclusive)
        VALUES('bind-reward-'||txid_current()::text,'subscription',true) RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let term = |id: i64, days: i32| json!({"group_id":id,"validity_days":days});
    let last = if fail { i64::MAX } else { group };
    for (key, value) in [
        (SWITCH, enabled.to_string()),
        ("auth_source_default_linuxdo_balance", "2.25".into()),
        ("auth_source_default_linuxdo_concurrency", "3".into()),
        (TERMS, json!([term(group, 2), term(last, 3)]).to_string()),
        (
            "default_subscriptions",
            json!([term(group, 12)]).to_string(),
        ),
        ("auth_source_default_email_balance", "99".into()),
        (
            "auth_source_default_email_grant_on_first_bind",
            "true".into(),
        ),
        (
            "auth_source_default_linuxdo_grant_on_signup",
            "false".into(),
        ),
    ] {
        tx.execute("INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",&[&key,&value]).await.unwrap();
    }
    group
}
async fn seed(tx: &Transaction<'_>) -> (Session, Identity) {
    let (s, u) = setup(tx, false).await;
    tx.execute(
        "UPDATE public.users SET balance=4.5,concurrency=7 WHERE id=$1",
        &[&u.id],
    )
    .await
    .unwrap();
    (s, read_identity_row(tx, u.id).await.unwrap())
}
async fn amounts(tx: &Transaction<'_>, id: i64) -> (f64, i32, i64, i64) {
    let r=tx.query_one("SELECT balance::float8,concurrency::int,
        (SELECT count(*) FROM public.user_provider_default_grants WHERE user_id=$1 AND provider_type='linuxdo' AND grant_reason='first_bind'),
        (SELECT count(*) FROM public.user_subscriptions WHERE user_id=$1)
        FROM public.users WHERE id=$1",&[&id]).await.unwrap();
    (r.get(0), r.get(1), r.get(2), r.get(3))
}
async fn term(tx: &Transaction<'_>, id: i64, group: i64) -> Option<(i32, String)> {
    tx.query_opt("SELECT (extract(epoch from expires_at-starts_at)/86400)::integer,notes FROM public.user_subscriptions
        WHERE user_id=$1 AND group_id=$2 AND deleted_at IS NULL AND status='active'",&[&id,&group]).await.unwrap().map(|r|(r.get(0),r.get(1)))
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn enabled_adds_provider_amounts_and_extends_the_same_term_before_rollback() {
    let mut c = writer().await;
    let mut tx = c.transaction().await.unwrap();
    let (s, u) = seed(&tx).await;
    let group = policy(&tx, true, false).await;
    let unit = tx.transaction().await.unwrap();
    assert!(matches!(
        apply(&unit, &s, &u, true, true).await,
        Ok(Staged::Checked { .. })
    ));
    let awarded = amounts(&unit, u.id).await;
    let sub = term(&unit, u.id, group).await;
    let avatar: bool = unit
        .query_one(
            "SELECT EXISTS(SELECT FROM public.user_avatars WHERE user_id=$1 AND url=$2)",
            &[&u.id, &AVATAR],
        )
        .await
        .unwrap()
        .get(0);
    unit.rollback().await.unwrap();
    assert!(restored(&tx, &s, &u).await);
    assert_eq!(amounts(&tx, u.id).await, (4.5, 7, 0, 0));
    tx.rollback().await.unwrap();
    assert_eq!(awarded, (6.75, 10, 1, 1));
    assert_eq!(sub, Some((5, format!("{NOTE}\n{NOTE}"))));
    assert!(avatar);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_second_group_rolls_back_partial_grant_identity_and_name_before_avatar() {
    let mut c = writer().await;
    let mut tx = c.transaction().await.unwrap();
    let (s, u) = seed(&tx).await;
    let group = policy(&tx, true, true).await;
    let unit = tx.transaction().await.unwrap();
    let result = apply(&unit, &s, &u, true, true).await;
    let partial = amounts(&unit, u.id).await;
    let sub = term(&unit, u.id, group).await;
    let order:bool=unit.query_one("SELECT EXISTS(SELECT FROM public.users u JOIN public.auth_identities i ON i.user_id=u.id
        JOIN public.identity_adoption_decisions d ON d.identity_id=i.id WHERE u.id=$1 AND length(u.username)=100
        AND d.adopt_avatar AND NOT EXISTS(SELECT FROM public.user_avatars WHERE user_id=$1))",&[&u.id]).await.unwrap().get(0);
    unit.rollback().await.unwrap();
    assert!(restored(&tx, &s, &u).await);
    assert_eq!(amounts(&tx, u.id).await, (4.5, 7, 0, 0));
    tx.rollback().await.unwrap();
    assert!(matches!(result, Err(ProfileError::GrantUnavailable)));
    assert!(order);
    assert_eq!(partial, (6.75, 10, 1, 1));
    assert_eq!(sub, Some((2, NOTE.into())));
}
async fn skip(prior: bool) {
    let mut c = writer().await;
    let tx = c.transaction().await.unwrap();
    let (s, u) = seed(&tx).await;
    policy(&tx, prior, true).await;
    if prior {
        tx.execute("INSERT INTO public.user_provider_default_grants(user_id,provider_type,grant_reason) VALUES($1,'linuxdo','first_bind')",&[&u.id]).await.unwrap();
    }
    assert!(matches!(
        apply(&tx, &s, &u, true, true).await,
        Ok(Staged::Checked { .. })
    ));
    let staged:bool=tx.query_one("SELECT EXISTS(SELECT FROM public.auth_identities i JOIN public.user_avatars a ON a.user_id=i.user_id WHERE i.user_id=$1)",&[&u.id]).await.unwrap().get(0);
    assert!(staged);
    assert_eq!(amounts(&tx, u.id).await, (4.5, 7, i64::from(prior), 0));
    tx.rollback().await.unwrap();
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn already_granted_does_not_retry_even_with_invalid_terms() {
    skip(true).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_ignores_invalid_terms_but_stages_adoption() {
    skip(false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn targeted_choice_inherits_global_fallbacks_without_email_or_signup_defaults() {
    let mut c = writer().await;
    let tx = c.transaction().await.unwrap();
    let (s, u) = setup(&tx, true).await;
    let group = policy(&tx, true, true).await;
    tx.batch_execute("UPDATE public.settings SET value='-1' WHERE key='auth_source_default_linuxdo_balance';
        UPDATE public.settings SET value='0' WHERE key='auth_source_default_linuxdo_concurrency';
        UPDATE public.settings SET value='[]' WHERE key='auth_source_default_linuxdo_subscriptions';
        INSERT INTO public.settings(key,value) VALUES('default_balance','7.25'),('default_concurrency','4') ON CONFLICT(key) DO UPDATE SET value=excluded.value").await.unwrap();
    let (start, workers, _, _) = amounts(&tx, u.id).await;
    assert!(matches!(
        apply(&tx, &s, &u, false, false).await,
        Ok(Staged::Checked { .. })
    ));
    let got = amounts(&tx, u.id).await;
    let sub = term(&tx, u.id, group).await;
    tx.rollback().await.unwrap();
    assert_eq!(got, (start + 7.25, workers + 4, 1, 1));
    assert_eq!(sub, Some((12, NOTE.into())));
}

async fn invalid_tail(mutation: &str) {
    use crate::profile::pending_linuxdo::unlinked::bind_login::ensure_staged;
    let mut c = writer().await;
    let mut tx = c.transaction().await.unwrap();
    let (s, u) = seed(&tx).await;
    policy(&tx, true, false).await;
    let unit = tx.transaction().await.unwrap();
    assert!(matches!(
        apply(&unit, &s, &u, true, true).await,
        Ok(Staged::Checked { .. })
    ));
    assert_eq!(
        unit.execute(mutation, &[&s.receipt.session]).await.unwrap(),
        1
    );
    let result = ensure_staged(&unit, s.receipt, &u).await;
    unit.rollback().await.unwrap();
    assert!(restored(&tx, &s, &u).await);
    assert_eq!(amounts(&tx, u.id).await, (4.5, 7, 0, 0));
    tx.rollback().await.unwrap();
    assert!(
        matches!(result, Err(ProfileError::CredentialsChanged)),
        "stale binding passed final check"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn expiry_after_subscription_invalidates_the_whole_transaction() {
    invalid_tail("UPDATE public.pending_auth_sessions SET expires_at=statement_timestamp()-interval '1 second' WHERE id=$1").await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_subject_after_subscription_invalidates_the_whole_transaction() {
    invalid_tail("UPDATE public.auth_identities SET provider_subject=provider_subject||'-changed' WHERE id=(SELECT identity_id FROM public.identity_adoption_decisions WHERE pending_auth_session_id=$1)").await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn detached_decision_after_subscription_invalidates_the_whole_transaction() {
    invalid_tail("UPDATE public.identity_adoption_decisions SET identity_id=NULL WHERE pending_auth_session_id=$1").await;
}
