//! Exercise the registration subtransaction without exposing a test-only
//! registration API or committing any fixture data.
use super::*;
use deadpool_postgres::Transaction;

async fn fixture() -> (deadpool_postgres::Object, deadpool_postgres::Object) {
    assert_eq!(std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref(), Ok("1"));
    let pg = "host=127.0.0.1 port=55432 user=postgres dbname=sub2api_rust_panel_test"
        .parse()
        .unwrap();
    let store = LocalStore::new_local(pg, crate::StoreLimits::default()).unwrap();
    let a = store.pool.get().await.unwrap();
    let b = store.pool.get().await.unwrap();
    for client in [&a, &b] {
        let safe:bool=client.query_one(
            "SELECT current_database()='sub2api_rust_panel_test' AND current_user='postgres'
                AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
                AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations)=306",
            &[],
        ).await.unwrap().get(0);
        assert!(safe);
    }
    (a, b)
}

async fn seed(tx: &Transaction<'_>) -> (String, String, i64) {
    configure_transaction(tx, Duration::from_secs(5))
        .await
        .unwrap();
    let row = tx
        .query_one(
            "INSERT INTO public.redeem_codes(code,type,value,status)
        VALUES(md5('rust-staging-' || txid_current()::text),'invitation',0,'unused')
        RETURNING code,id, 'rust-stage-'||id::text||'@example.invalid'",
            &[],
        )
        .await
        .unwrap();
    (row.get(2), row.get(0), row.get(1))
}

fn input<'a>(email: &'a str, code: &'a str, id: i64) -> CheckedAccount<'a> {
    CheckedAccount::new(PasswordRegistration {
        email,
        invitation: Some(Invitation { id, code }),
        domain_quota: None,
        password_hash: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        balance: "1.75",
        concurrency: 2,
        rpm_limit: 0,
        settings: &[],
        promo_code: None,
        affiliate_code: None,
    })
    .unwrap()
}

async fn restored(tx: &Transaction<'_>, email: &str, id: i64) -> bool {
    tx.query_one(
        "SELECT status='unused' AND used_by IS NULL AND used_at IS NULL
        AND NOT EXISTS(SELECT 1 FROM public.users WHERE email=$1)
        FROM public.redeem_codes WHERE id=$2",
        &[&email, &id],
    )
    .await
    .unwrap()
    .get(0)
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn identity_conflict_after_staging_cannot_publish_an_account_or_spend_an_invitation() {
    let (mut writer, observer) = fixture().await;
    let mut outer = writer.transaction().await.unwrap();
    let (email, code, id) = seed(&outer).await;
    let unit = outer.transaction().await.unwrap();
    let user = stage_account(&unit, input(&email, &code, id))
        .await
        .unwrap();
    let claimed: bool = unit
        .query_one(
            "SELECT r.status='used' AND r.used_at IS NOT NULL
        AND u.balance=1.75 AND u.concurrency=2 AND u.email=$1 FROM public.redeem_codes r
        JOIN public.users u ON u.id=r.used_by WHERE r.id=$2 AND u.id=$3",
            &[&email, &id, &user],
        )
        .await
        .unwrap()
        .get(0);
    let insert =
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
                VALUES ($1,'linuxdo','linuxdo',$2)";
    let subject = format!("stage-{id}");
    unit.execute(insert, &[&user, &subject]).await.unwrap();
    let hidden: bool = observer
        .query_one(
            "SELECT NOT EXISTS(SELECT 1 FROM public.users WHERE id=$1)
        AND NOT EXISTS(SELECT 1 FROM public.auth_identities WHERE user_id=$1)",
            &[&user],
        )
        .await
        .unwrap()
        .get(0);
    let conflict = unit.execute(insert, &[&user, &subject]).await.unwrap_err();
    unit.rollback().await.unwrap();
    let intact = restored(&outer, &email, id).await;
    let absent: bool = outer
        .query_one(
            "SELECT NOT EXISTS(SELECT 1 FROM public.auth_identities WHERE user_id=$1)",
            &[&user],
        )
        .await
        .unwrap()
        .get(0);
    outer.rollback().await.unwrap();
    assert_eq!(
        conflict.code(),
        Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
    );
    assert!(claimed && hidden && intact && absent);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn stale_invitation_and_late_rejection_leave_the_outer_transaction_reusable() {
    let (mut writer, _observer) = fixture().await;
    let mut outer = writer.transaction().await.unwrap();
    let (email, code, id) = seed(&outer).await;
    let unit = outer.transaction().await.unwrap();
    let result = stage_account(&unit, input(&email, &code, -1)).await;
    unit.rollback().await.unwrap();
    assert!(matches!(result, Err(RegistrationError::InvalidInvitation)));
    assert!(restored(&outer, &email, id).await);
    let unit = outer.transaction().await.unwrap();
    let user = stage_account(&unit, input(&email, &code, id))
        .await
        .unwrap();
    assert!(user > 0);
    // An application failure (not a SQL error) must be able to roll back
    // both rows even after the shared helper returned success.
    unit.rollback().await.unwrap();
    assert!(restored(&outer, &email, id).await);
    outer.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancelled_caller_drops_uncommitted_user_and_invitation_claim() {
    let (mut writer, _observer) = fixture().await;
    let mut outer = writer.transaction().await.unwrap();
    let (email, code, id) = seed(&outer).await;
    {
        let (staged, ready) = tokio::sync::oneshot::channel();
        let action = async {
            let unit = outer.transaction().await.unwrap();
            let user = stage_account(&unit, input(&email, &code, id))
                .await
                .unwrap();
            staged.send(user).unwrap();
            std::future::pending::<()>().await;
            unit.commit().await.unwrap();
        };
        tokio::select! {
            _=action=>panic!("unexpected early commit"),
            user=ready=>assert!(user.unwrap()>0),
        }
    }
    assert!(restored(&outer, &email, id).await);
    outer.rollback().await.unwrap();
}

pub(crate) async fn synthetic_invitation(tx: &Transaction<'_>) -> (String, i64) {
    let (_, code, id) = seed(tx).await;
    (code, id)
}
pub(crate) fn invitation(code: &str, id: i64) -> Invitation<'_> {
    Invitation { code, id }
}
