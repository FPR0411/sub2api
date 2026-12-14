//! Changes committed after the first-bind settings read but before the claim.
use super::*;
const FIRST: &str = "auth_source_default_linuxdo_grant_on_first_bind";
const BALANCE: &str = "auth_source_default_linuxdo_balance";
const SUBS: &str = "auth_source_default_linuxdo_subscriptions";
#[derive(Clone, Copy)]
enum Change {
    Amount,
    Choice,
    Duplicate,
    Unchanged,
}

async fn during_claim(change: Change) {
    let mock = Mock::new().await;
    let mut p = Probe::start(&mock, false).await;
    p.b.set(FIRST, "true").await;
    let (extra, _, _) = p.b.f.user("user").await;
    let before = p.snapshot().await;
    let db = &p.b.f.db;
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'; LOCK TABLE public.user_provider_default_grants IN SHARE MODE").await.unwrap();
    let (seen, response) = {
        let request = p.check(&p.other, PASSWORD);
        tokio::pin!(request);
        let blocked = async {
            loop {
                let seen: bool = db
                    .query_one(
                        "SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted
                  AND relation='public.user_provider_default_grants'::regclass
                  AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if seen {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let (seen, early) = tokio::select! {
            response=&mut request=>(false,Some(response)),
            waited=timeout(Duration::from_secs(4),blocked)=>(waited.is_ok(),None),
        };
        if seen {
            match change {
                Change::Amount => p.b.set(BALANCE, "9.25").await,
                Change::Choice => p.b.set(VERIFY, "false").await,
                Change::Duplicate => {
                    db.execute(
                        "UPDATE public.users SET email=$1 WHERE id=$2",
                        &[&format!(" {} ", p.other.to_ascii_uppercase()), &extra],
                    )
                    .await
                    .unwrap();
                }
                Change::Unchanged => (),
            }
        }
        db.batch_execute("COMMIT").await.unwrap();
        (
            seen,
            match early {
                Some(r) => r,
                None => request.await,
            },
        )
    };
    let same = before == p.snapshot().await;
    p.finish().await;
    assert!(seen, "claim was not attempted");
    assert!(same, "grant or binding escaped rollback");
    match change {
        Change::Amount | Change::Duplicate => preserved(&response, 503, "SERVICE_UNAVAILABLE"),
        Change::Choice => rejected(&response, 404, MISSING),
        Change::Unchanged => preserved(&response, 501, UNSUPPORTED),
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn grant_amount_changed_during_claim() {
    during_claim(Change::Amount).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn email_match_changed_during_claim() {
    during_claim(Change::Duplicate).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn original_choice_policy_changed_during_claim() {
    during_claim(Change::Choice).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn valid_grant_preview_rolls_back_the_claim() {
    during_claim(Change::Unchanged).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn failing_group_rolls_back_and_preserves_the_original_choice() {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    p.b.set(FIRST, "true").await;
    p.b.set(
        SUBS,
        &json!([{"group_id":i64::MAX,"validity_days":1}]).to_string(),
    )
    .await;
    let before = p.snapshot().await;
    let failed = p.check(&p.other, PASSWORD).await;
    let same = before == p.snapshot().await;
    p.b.set(SUBS, "[]").await;
    let retry = p.check(&p.other, PASSWORD).await;
    let still_same = before == p.snapshot().await;
    p.finish().await;
    assert!(same && still_same);
    preserved(&failed, 503, "SERVICE_UNAVAILABLE");
    preserved(&retry, 501, UNSUPPORTED);
}
