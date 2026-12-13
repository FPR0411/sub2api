//! Reuse the real choice issuer and disposable rollback scope; no HTTP grant.
use super::super::super::bind_login::{Guard, lock};
use super::{Session, Transaction, writer};
use crate::{
    identity::{Identity, read_identity_row},
    profile::{ProfileError, pending_logout},
};

async fn issued(tx: &Transaction<'_>) -> (Session, Identity) {
    let s = Session::issue(tx).await;
    tx.batch_execute(
        "INSERT INTO public.settings(key,value) VALUES ('backend_mode_enabled','false'),
        ('session_binding_enabled','true') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
    )
    .await
    .unwrap();
    let id=tx.query_one("INSERT INTO public.users(email,password_hash,role,status)
        VALUES ('rust-panel-0-0-'||txid_current()::text||'@example.invalid','fixture-only','user','active') RETURNING id",&[]).await.unwrap().get(0);
    (s, read_identity_row(tx, id).await.unwrap())
}
async fn check(tx: &Transaction<'_>, s: &Session, u: &Identity) -> Result<Guard, ProfileError> {
    lock(tx, s.receipt, &s.token, &s.browser, u).await
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn checked_choice_and_consumption_can_roll_back_together() {
    let mut c = writer().await;
    let mut tx = c.transaction().await.unwrap();
    let (s, u) = issued(&tx).await;
    let unit = tx.transaction().await.unwrap();
    assert!(matches!(
        check(&unit, &s, &u).await,
        Ok(Guard::Checked { .. })
    ));
    assert!(
        pending_logout::consume_locked(&unit, s.receipt.session)
            .await
            .unwrap()
    );
    assert!(matches!(
        check(&unit, &s, &u).await,
        Err(ProfileError::CredentialsChanged)
    ));
    unit.rollback().await.unwrap();
    assert!(matches!(
        check(&tx, &s, &u).await,
        Ok(Guard::Checked { .. })
    ));
    tx.rollback().await.unwrap();
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn enrollment_change_and_role_change_require_a_fresh_snapshot() {
    let mut c = writer().await;
    let tx = c.transaction().await.unwrap();
    let (s, user) = issued(&tx).await;
    tx.execute(
        "UPDATE public.users SET totp_enabled=true WHERE id=$1",
        &[&user.id],
    )
    .await
    .unwrap();
    assert!(matches!(
        check(&tx, &s, &user).await,
        Err(ProfileError::CredentialsChanged)
    ));
    let enrolled = read_identity_row(&tx, user.id).await.unwrap();
    assert!(matches!(
        check(&tx, &s, &enrolled).await,
        Ok(Guard::SecondFactor)
    ));
    tx.execute(
        "UPDATE public.settings SET value='true' WHERE key='backend_mode_enabled'",
        &[],
    )
    .await
    .unwrap();
    assert!(matches!(
        check(&tx, &s, &enrolled).await,
        Ok(Guard::AdminOnly)
    ));
    tx.execute(
        "UPDATE public.users SET role='admin' WHERE id=$1",
        &[&user.id],
    )
    .await
    .unwrap();
    assert!(matches!(
        check(&tx, &s, &enrolled).await,
        Err(ProfileError::CredentialsChanged)
    ));
    let admin = read_identity_row(&tx, user.id).await.unwrap();
    assert!(matches!(
        check(&tx, &s, &admin).await,
        Ok(Guard::SecondFactor)
    ));
    tx.rollback().await.unwrap();
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn inactive_snapshot_cannot_be_reused_after_reactivation() {
    let mut c = writer().await;
    let tx = c.transaction().await.unwrap();
    let (s, u) = issued(&tx).await;
    tx.execute(
        "UPDATE public.users SET status='disabled' WHERE id=$1",
        &[&u.id],
    )
    .await
    .unwrap();
    let disabled = read_identity_row(&tx, u.id).await.unwrap();
    tx.execute(
        "UPDATE public.users SET status='active' WHERE id=$1",
        &[&u.id],
    )
    .await
    .unwrap();
    let stale = check(&tx, &s, &disabled).await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(stale, Err(ProfileError::CredentialsChanged)),
        "inactive snapshot passed after reactivation"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn browser_and_login_policy_are_required_inside_the_transaction() {
    let mut c = writer().await;
    let tx = c.transaction().await.unwrap();
    let (s, u) = issued(&tx).await;
    let wrong = "x".repeat(43);
    assert!(matches!(
        lock(&tx, s.receipt, &s.token, &wrong, &u).await,
        Err(ProfileError::CredentialsChanged)
    ));
    tx.execute(
        "DELETE FROM public.settings WHERE key='session_binding_enabled'",
        &[],
    )
    .await
    .unwrap();
    assert!(matches!(
        check(&tx, &s, &u).await,
        Err(ProfileError::DataLimit)
    ));
    tx.rollback().await.unwrap();
}

#[path = "linuxdo_bind_adoption_tests.rs"]
mod adoption_tests;
