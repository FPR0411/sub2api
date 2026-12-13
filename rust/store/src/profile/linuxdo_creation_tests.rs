//! Compose the real fixture issuer, row guard, account staging and consumption
//! under rollback only. No test route, fabricated receipt or published user.
use super::super::super::PreparedSession;
use super::*;
use crate::{
    profile::{LinuxDoFixtureIntent, PendingLinuxDoFixture, pending_logout},
    registration::{CheckedAccount, PasswordRegistration, stage_account},
};
use serde_json::json;
use std::time::Duration;

const ADDRESS: &str = "rust-guard+exact@example.invalid";
fn store() -> LocalStore {
    assert_eq!(std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref(), Ok("1"));
    let pg = "host=127.0.0.1 port=55432 user=postgres dbname=sub2api_rust_panel_test"
        .parse()
        .unwrap();
    LocalStore::new_local(pg, crate::StoreLimits::default()).unwrap()
}
async fn writer() -> deadpool_postgres::Object {
    let store = store();
    let client = store.pool.get().await.unwrap();
    let safe: bool = client
        .query_one(
            "SELECT current_database()='sub2api_rust_panel_test' AND current_user='postgres'
         AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
         AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations)=306",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(safe);
    client
}
struct Session {
    receipt: LinuxDoFixtureReceipt,
    token: String,
    browser: String,
}
impl Session {
    async fn issue(tx: &Transaction<'_>) -> Self {
        Self::with_avatar(tx, "").await
    }
    async fn with_avatar(tx: &Transaction<'_>, avatar: &str) -> Self {
        crate::registration::configure_transaction(tx, Duration::from_secs(5))
            .await
            .unwrap();
        tx.batch_execute(
            "SET LOCAL lock_timeout='500ms';
            INSERT INTO public.settings(key,value) VALUES ('email_verify_enabled','true'),
                ('force_email_on_third_party_signup','false'),('registration_enabled','true')
                ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
        )
        .await
        .unwrap();
        Self::issue_only(tx, avatar).await
    }
    async fn issue_only(tx: &Transaction<'_>, avatar: &str) -> Self {
        let n: i64 = tx
            .query_one("SELECT txid_current()::bigint", &[])
            .await
            .unwrap()
            .get(0);
        let token = format!("{n:048x}");
        let browser = format!("{n:043x}");
        let claims = json!({"subject":format!("guard-{n}"),"email":format!("linuxdo-guard-{n}@linuxdo-connect.invalid"),
            "username":"guard", "suggested_display_name":"Local", "suggested_avatar_url":avatar});
        let receipt = PreparedSession::new(PendingLinuxDoFixture {
            intent: LinuxDoFixtureIntent::Login,
            token: &token,
            browser: &browser,
            redirect: "/usage",
            promo: None,
            claims: &claims,
        })
        .unwrap()
        .issue(tx)
        .await
        .unwrap();
        Self {
            receipt,
            token,
            browser,
        }
    }
    fn request(&self) -> CreationRequest<'_> {
        CreationRequest::new(self.receipt, &self.token, &self.browser, ADDRESS).unwrap()
    }
}
fn safe(redirect: &str, name: &str, avatar: &str) -> bool {
    redirect == "/usage" && name == "Local" && avatar.is_empty()
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn locked_session_and_account_can_be_rolled_back_together() {
    let mut client = writer().await;
    let mut outer = client.transaction().await.unwrap();
    let session = Session::issue(&outer).await;
    let unit = outer.transaction().await.unwrap();
    let request = session.request();
    let locked = request.lock(&unit, safe).await.unwrap();
    let input = CheckedAccount::new(PasswordRegistration {
        email: request.email,
        invitation: None,
        domain_quota: None,
        password_hash: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        balance: "0",
        concurrency: 1,
        rpm_limit: 0,
        settings: &[("registration_enabled", Some("true"))],
        promo_code: None,
        affiliate_code: None,
    })
    .unwrap();
    let user = stage_account(locked.tx, input).await.unwrap();
    assert!(
        pending_logout::consume_locked(locked.tx, session.receipt.session)
            .await
            .unwrap()
    );
    assert!(
        !pending_logout::consume_locked(locked.tx, session.receipt.session)
            .await
            .unwrap()
    );
    assert!(matches!(
        request.lock(&unit, safe).await,
        Err(ProfileError::CredentialsChanged)
    ));
    unit.rollback().await.unwrap();
    let absent: bool = outer
        .query_one(
            "SELECT NOT EXISTS(SELECT 1 FROM public.users WHERE id=$1)",
            &[&user],
        )
        .await
        .unwrap()
        .get(0);
    assert!(absent && request.lock(&outer, safe).await.is_ok());
    outer.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn guard_rejects_foreign_browser_token_policy_and_unsafe_projection() {
    let mut client = writer().await;
    let tx = client.transaction().await.unwrap();
    let session = Session::issue(&tx).await;
    let wrong_browser = "z".repeat(43);
    let wrong_token = "e".repeat(48);
    for (token, browser) in [
        (&session.token, &wrong_browser),
        (&wrong_token, &session.browser),
    ] {
        let request = CreationRequest::new(session.receipt, token, browser, ADDRESS).unwrap();
        assert!(matches!(
            request.lock(&tx, safe).await,
            Err(ProfileError::CredentialsChanged)
        ));
    }
    assert!(matches!(
        session.request().lock(&tx, |_, _, _| false).await,
        Err(ProfileError::Missing)
    ));
    tx.execute(
        "UPDATE public.settings SET value='false' WHERE key='email_verify_enabled'",
        &[],
    )
    .await
    .unwrap();
    assert!(matches!(
        session.request().lock(&tx, safe).await,
        Err(ProfileError::CredentialsChanged)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn storage_guard_requires_one_nonempty_synthetic_mailbox_even_without_http() {
    let mut client = writer().await;
    let tx = client.transaction().await.unwrap();
    let session = Session::issue(&tx).await;
    let invalid = [
        "@example.invalid",
        "x@other.invalid@example.invalid",
        "x y@example.invalid",
        "x@outside.invalid",
    ];
    let rejected = invalid.iter().all(|email| {
        CreationRequest::new(session.receipt, &session.token, &session.browser, email).is_err()
    });
    tx.rollback().await.unwrap();
    assert!(rejected, "store accepted malformed fixture mailbox");
}

#[path = "linuxdo_signup_tests.rs"]
mod signup_tests;

#[path = "linuxdo_completion_tests.rs"]
mod completion_tests;

#[path = "linuxdo_bind_guard_tests.rs"]
mod guard_tests;
