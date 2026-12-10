//! Opt-in, real PostgreSQL tests against a full-migration disposable clone.
//! Never use a production URL. Run with SUB2API_LOCAL_DB_TESTS=1 and --ignored.

#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn subscription_expiry_settlement_mixed_costs_and_missing_group() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let group: i64 =
        f.db.query_one(
            "INSERT INTO groups(name) VALUES($1) RETURNING id",
            &[&format!("{}-group", f.prefix)],
        )
        .await
        .unwrap()
        .get(0);
    let subscription:i64=f.db.query_one("INSERT INTO user_subscriptions(user_id,group_id,starts_at,expires_at) VALUES($1,$2,NOW()-INTERVAL '2 days',NOW()-INTERVAL '1 day') RETURNING id",&[&f.user,&group]).await.unwrap().get(0);
    let c = BillingCommand {
        subscription_id: Some(subscription),
        subscription_cost: 0.000078125,
        ..f.command("sub", 0.0)
    };
    assert!(s.apply(&c).await.unwrap().applied);
    assert!(!s.apply(&c).await.unwrap().applied);
    assert_eq!(f.balance().await, "10.00000000");
    let row=f.db.query_one("SELECT daily_usage_usd::text,weekly_usage_usd::text,monthly_usage_usd::text FROM user_subscriptions WHERE id=$1",&[&subscription]).await.unwrap();
    for i in 0..3 {
        assert_eq!(row.get::<_, String>(i), "0.0000781300");
    }
    // The repository applies BOTH dimensions when both are explicitly supplied;
    // upstream command construction normally chooses one. Do not silently alter it.
    let mixed = BillingCommand {
        request_id: format!("{}-mixed", f.prefix),
        subscription_cost: 0.25,
        balance_cost: 1.0,
        ..c.clone()
    };
    assert!(s.apply(&mixed).await.unwrap().applied);
    assert_eq!(f.balance().await, "9.00000000");
    let row =
        f.db.query_one(
            "SELECT daily_usage_usd::text FROM user_subscriptions WHERE id=$1",
            &[&subscription],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "0.2500781300");
    f.db.execute("UPDATE groups SET deleted_at=NOW() WHERE id=$1", &[&group])
        .await
        .unwrap();
    let missing = BillingCommand {
        request_id: format!("{}-missing-group", f.prefix),
        ..c
    };
    assert!(matches!(
        s.apply(&missing).await,
        Err(StoreError::SubscriptionNotFound)
    ));
    assert_eq!(f.hot_count(&missing).await, 0);
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn rate_windows_preserve_null_usage_reset_expired_and_skip_deleted_key() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    f.db.execute("UPDATE api_keys SET usage_5h=2,usage_1d=3,usage_7d=4,window_5h_start=NULL,window_1d_start=NULL,window_7d_start=NULL WHERE id=$1",&[&f.key]).await.unwrap();
    let c = BillingCommand {
        api_key_rate_limit_cost: 0.1,
        ..f.command("rate-null", 0.0)
    };
    assert!(s.apply(&c).await.unwrap().applied);
    let row=f.db.query_one("SELECT usage_5h::text,usage_1d::text,usage_7d::text,window_5h_start IS NOT NULL,window_1d_start=date_trunc('day',NOW()),window_7d_start=date_trunc('day',NOW()) FROM api_keys WHERE id=$1",&[&f.key]).await.unwrap();
    for (i, value) in ["2.10000000", "3.10000000", "4.10000000"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(row.get::<_, String>(i), value);
        assert!(row.get::<_, bool>(i + 3));
    }
    f.db.execute("UPDATE api_keys SET usage_5h=99,usage_1d=99,usage_7d=99,window_5h_start=NOW()-INTERVAL '6 hours',window_1d_start=NOW()-INTERVAL '25 hours',window_7d_start=NOW()-INTERVAL '8 days' WHERE id=$1",&[&f.key]).await.unwrap();
    let reset = BillingCommand {
        api_key_rate_limit_cost: 0.25,
        ..f.command("rate-reset", 0.0)
    };
    s.apply(&reset).await.unwrap();
    let row =
        f.db.query_one(
            "SELECT usage_5h::text,usage_1d::text,usage_7d::text FROM api_keys WHERE id=$1",
            &[&f.key],
        )
        .await
        .unwrap();
    for i in 0..3 {
        assert_eq!(row.get::<_, String>(i), "0.25000000");
    }
    f.db.execute(
        "UPDATE api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&f.key],
    )
    .await
    .unwrap();
    let deleted = BillingCommand {
        api_key_rate_limit_cost: 0.5,
        ..f.command("rate-deleted", 1.0)
    };
    assert!(s.apply(&deleted).await.unwrap().applied);
    assert_eq!(f.balance().await, "9.00000000");
    let usage: String =
        f.db.query_one("SELECT usage_5h::text FROM api_keys WHERE id=$1", &[&f.key])
            .await
            .unwrap()
            .get(0);
    assert_eq!(usage, "0.25000000");
}
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use sub2api_billing::BillingCommand;
use sub2api_store::{LocalStore, StoreError, StoreLimits};
use tokio::{
    sync::{Mutex, OwnedMutexGuard},
    task::JoinHandle,
};
use tokio_postgres::{Client, Config, NoTls};
static SERIAL: OnceLock<Arc<Mutex<()>>> = OnceLock::new();
fn config() -> Config {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(55432)
        .user("postgres")
        .dbname("sub2api_rust_store_test")
        .application_name("sub2api-rust-store-tests")
        .options("-c timezone=UTC");
    c
}
struct Fixture {
    db: Client,
    driver: JoinHandle<()>,
    _serial: OwnedMutexGuard<()>,
    user: i64,
    key: i64,
    prefix: String,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl Fixture {
    async fn new() -> Self {
        assert_eq!(
            std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref(),
            Ok("1"),
            "Explicit local-test opt-in required"
        );
        let serial = SERIAL
            .get_or_init(|| Arc::new(Mutex::new(())))
            .clone()
            .lock_owned()
            .await;
        let (db, conn) = config()
            .connect(NoTls)
            .await
            .expect("disposable full-schema database must be running");
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let baseline: i64 = db
            .query_one("SELECT count(*) FROM schema_migrations", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            baseline, 306,
            "must use all unchanged upstream migrations, not a toy schema"
        );
        let prefix = format!(
            "rust-store-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let email = format!("{prefix}@example.invalid");
        let user=db.query_one("INSERT INTO users (email,password_hash,balance) VALUES ($1,'not-a-real-login-hash',10) RETURNING id",&[&email]).await.unwrap().get(0);
        let key=db.query_one("INSERT INTO api_keys (user_id,key,name,status,quota) VALUES ($1,$2,'synthetic-local-test','active',1) RETURNING id",&[&user,&format!("sk-{prefix}")]).await.unwrap().get(0);
        Self {
            db,
            driver,
            _serial: serial,
            user,
            key,
            prefix,
        }
    }
    fn store(&self, limits: StoreLimits) -> LocalStore {
        LocalStore::new_local(config(), limits).unwrap()
    }
    fn command(&self, suffix: &str, cost: f64) -> BillingCommand {
        BillingCommand {
            request_id: format!("{}-{suffix}", self.prefix),
            user_id: self.user,
            api_key_id: self.key,
            account_id: 1,
            account_type: "oauth".to_owned(),
            model: "local-test-model".to_owned(),
            balance_cost: cost,
            api_key_quota_cost: cost,
            ..Default::default()
        }
    }
    async fn balance(&self) -> String {
        self.db
            .query_one("SELECT balance::text FROM users WHERE id=$1", &[&self.user])
            .await
            .unwrap()
            .get(0)
    }
    async fn quota(&self) -> String {
        self.db
            .query_one(
                "SELECT quota_used::text FROM api_keys WHERE id=$1",
                &[&self.key],
            )
            .await
            .unwrap()
            .get(0)
    }
    async fn hot_count(&self, c: &BillingCommand) -> i64 {
        self.db
            .query_one(
                "SELECT count(*) FROM usage_billing_dedup WHERE request_id=$1 AND api_key_id=$2",
                &[&c.request_id, &c.api_key_id],
            )
            .await
            .unwrap()
            .get(0)
    }
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn exact_amounts_hot_replay_and_fingerprint_conflict() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let c = f.command("exact", 0.000078125);
    let first = s.apply(&c).await.unwrap();
    assert!(first.applied);
    assert_eq!(first.new_balance.as_deref(), Some("9.99992187"));
    assert_eq!(f.balance().await, "9.99992187");
    assert_eq!(f.quota().await, "0.00007813");
    assert!(!s.apply(&c).await.unwrap().applied);
    let changed = BillingCommand {
        input_tokens: 1,
        ..c.clone()
    };
    assert!(matches!(s.apply(&changed).await, Err(StoreError::Conflict)));
    assert_eq!(f.balance().await, "9.99992187");
    assert_eq!(f.hot_count(&c).await, 1);
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn archive_replay_and_conflict_remove_uncommitted_hot_claim() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let c = f.command("archive", 1.0);
    let n = c.normalize().unwrap();
    f.db.execute("INSERT INTO usage_billing_dedup_archive(request_id,api_key_id,request_fingerprint,created_at) VALUES($1,$2,$3,NOW())",&[&n.request_id,&n.api_key_id,&n.fingerprint]).await.unwrap();
    assert!(!s.apply(&c).await.unwrap().applied);
    assert_eq!(f.hot_count(&c).await, 0);
    let changed = BillingCommand {
        balance_cost: 2.0,
        ..c.clone()
    };
    assert!(matches!(s.apply(&changed).await, Err(StoreError::Conflict)));
    assert_eq!(f.hot_count(&c).await, 0);
    assert_eq!(f.balance().await, "10.00000000");
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn insufficient_balance_is_debt_and_deleted_key_is_skipped() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    f.db.execute(
        "UPDATE api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&f.key],
    )
    .await
    .unwrap();
    let r = s.apply(&f.command("debt", 11.0)).await.unwrap();
    assert!(r.applied && r.balance_overdrafted);
    assert_eq!(f.balance().await, "-1.00000000");
    assert_eq!(f.quota().await, "0.00000000");
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn quota_threshold_disables_active_but_does_not_reactivate_disabled_key() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    f.db.execute("UPDATE api_keys SET quota=0.05 WHERE id=$1", &[&f.key])
        .await
        .unwrap();
    assert!(
        s.apply(&f.command("threshold", 0.05))
            .await
            .unwrap()
            .api_key_quota_exhausted
    );
    let status: String =
        f.db.query_one("SELECT status FROM api_keys WHERE id=$1", &[&f.key])
            .await
            .unwrap()
            .get(0);
    assert_eq!(status, "quota_exhausted");
    f.db.execute(
        "UPDATE api_keys SET status='disabled',quota_used=0 WHERE id=$1",
        &[&f.key],
    )
    .await
    .unwrap();
    s.apply(&f.command("disabled", 0.06)).await.unwrap();
    let status: String =
        f.db.query_one("SELECT status FROM api_keys WHERE id=$1", &[&f.key])
            .await
            .unwrap()
            .get(0);
    assert_eq!(status, "disabled");
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn missing_user_rolls_back_claim() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let mut c = f.command("missing", 1.0);
    c.user_id = i64::MAX;
    assert!(matches!(s.apply(&c).await, Err(StoreError::UserNotFound)));
    assert_eq!(f.hot_count(&c).await, 0);
    assert_eq!(f.quota().await, "0.00000000");
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn sql_failure_after_balance_update_rolls_back_every_effect() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let c = f.command("rollback", 1.0);
    let ddl = format!(
        "CREATE OR REPLACE FUNCTION rust_test_fail_key() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.id={} THEN RAISE EXCEPTION 'synthetic test failure' USING ERRCODE='23514'; END IF; RETURN NEW; END $$; CREATE TRIGGER rust_test_fail_key BEFORE UPDATE ON api_keys FOR EACH ROW EXECUTE FUNCTION rust_test_fail_key();",
        f.key
    );
    f.db.batch_execute(&ddl).await.unwrap();
    let result = s.apply(&c).await;
    f.db.batch_execute(
        "DROP TRIGGER rust_test_fail_key ON api_keys; DROP FUNCTION rust_test_fail_key();",
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(StoreError::Database(_))));
    assert_eq!(f.balance().await, "10.00000000");
    assert_eq!(f.quota().await, "0.00000000");
    assert_eq!(f.hot_count(&c).await, 0);
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn account_numeric_scan_failure_cannot_hide_behind_an_earlier_crossing() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let id=account(&f,r#"{"quota_limit":1,"quota_used":0.9,"quota_daily_limit":"1e400","quota_daily_used":"1e400","quota_daily_start":"2100-01-01T00:00:00Z"}"#).await;
    let c = BillingCommand {
        account_id: id,
        account_type: "apikey".into(),
        account_quota_cost: 0.2,
        ..f.command("numeric-scan", 0.1)
    };
    assert!(matches!(s.apply(&c).await,Err(StoreError::Database(code)) if code=="22003"));
    assert_eq!(f.balance().await, "10.00000000");
    assert_eq!(f.quota().await, "0.00000000");
    assert_eq!(f.hot_count(&c).await, 0);
}
async fn account(f: &Fixture, extra: &str) -> i64 {
    f.db.query_one("INSERT INTO accounts(name,platform,type,credentials,extra) VALUES($1,'anthropic','apikey','{}'::jsonb,$2::text::jsonb) RETURNING id",&[&format!("{}-account",f.prefix),&extra]).await.unwrap().get(0)
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn account_stale_hints_fall_back_to_real_limits_and_emit_one_outbox_event() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let id=account(&f,r#"{"quota_limit":1,"quota_used":0.9,"quota_daily_limit":0.2,"quota_daily_used":99,"quota_weekly_limit":0.2,"quota_weekly_used":99,"tag":"preserve-me"}"#).await;
    let c = BillingCommand {
        account_id: id,
        account_type: "apikey".into(),
        account_quota_cost: 0.25,
        ..f.command("account", 0.1)
    };
    assert!(s.apply(&c).await.unwrap().applied);
    let row=f.db.query_one("SELECT extra->>'quota_used',extra->>'quota_daily_used',extra->>'quota_weekly_used',extra->>'tag' FROM accounts WHERE id=$1",&[&id]).await.unwrap();
    for (i, want) in ["1.15000000", "0.25000000", "0.25000000", "preserve-me"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(row.get::<_, String>(i), want);
    }
    let count:i64=f.db.query_one("SELECT count(*) FROM scheduler_outbox WHERE account_id=$1 AND event_type='account_changed' AND dedup_key IS NOT NULL",&[&id]).await.unwrap().get(0);
    assert_eq!(count, 1);
    let exact:bool=f.db.query_one("SELECT dedup_key='scheduler_outbox:'||encode(sha256(convert_to('account_changed','UTF8')||decode('00','hex')||convert_to($1::bigint::text,'UTF8')||decode('0000','hex')),'hex') FROM scheduler_outbox WHERE account_id=$1 AND dedup_key IS NOT NULL",&[&id]).await.unwrap().get(0);
    assert!(
        exact,
        "outbox material must match original NUL-separated format"
    );
    assert!(!s.apply(&c).await.unwrap().applied);
    assert_eq!(f.balance().await, "9.90000000");
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn account_fixed_resets_choose_future_timezone_boundaries_and_deleted_account_skips() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let id=account(&f,r#"{"quota_daily_limit":10,"quota_daily_used":99,"quota_daily_reset_mode":"fixed","quota_daily_reset_at":"1970-01-01T00:00:00Z","quota_daily_reset_hour":4,"quota_weekly_limit":10,"quota_weekly_used":99,"quota_weekly_reset_mode":"fixed","quota_weekly_reset_at":"1970-01-01T00:00:00Z","quota_weekly_reset_day":1,"quota_weekly_reset_hour":7,"quota_reset_timezone":"America/New_York"}"#).await;
    let c = BillingCommand {
        account_id: id,
        account_type: "APIKEY".into(),
        account_quota_cost: 0.5,
        account_quota_has_daily_limit: true,
        account_quota_has_weekly_limit: true,
        ..f.command("fixed", 0.0)
    };
    assert!(s.apply(&c).await.unwrap().applied);
    let row=f.db.query_one("SELECT extra->>'quota_daily_used',extra->>'quota_weekly_used',(extra->>'quota_daily_reset_at')::timestamptz>NOW(),(extra->>'quota_weekly_reset_at')::timestamptz>NOW() FROM accounts WHERE id=$1",&[&id]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "0.50000000");
    assert_eq!(row.get::<_, String>(1), "0.50000000");
    assert!(row.get::<_, bool>(2) && row.get::<_, bool>(3));
    f.db.execute("UPDATE accounts SET deleted_at=NOW() WHERE id=$1", &[&id])
        .await
        .unwrap();
    let deleted = BillingCommand {
        account_id: id,
        account_type: "apikey".into(),
        account_quota_cost: 1.0,
        ..f.command("deleted-account", 1.0)
    };
    assert!(s.apply(&deleted).await.unwrap().applied);
    assert_eq!(f.balance().await, "9.00000000");
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn account_outbox_failure_rolls_back_balance_key_quota_and_claim() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let id = account(&f, r#"{"quota_limit":1,"quota_used":0.9}"#).await;
    let c = BillingCommand {
        account_id: id,
        account_type: "apikey".into(),
        account_quota_cost: 0.2,
        ..f.command("outbox-failure", 0.1)
    };
    f.db.batch_execute(&format!("CREATE OR REPLACE FUNCTION rust_test_fail_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.account_id={} THEN RAISE EXCEPTION 'synthetic outbox failure' USING ERRCODE='23514'; END IF; RETURN NEW; END $$; CREATE TRIGGER rust_test_fail_outbox BEFORE INSERT ON scheduler_outbox FOR EACH ROW EXECUTE FUNCTION rust_test_fail_outbox();",id)).await.unwrap();
    let result = s.apply(&c).await;
    f.db.batch_execute("DROP TRIGGER rust_test_fail_outbox ON scheduler_outbox; DROP FUNCTION rust_test_fail_outbox();").await.unwrap();
    assert!(matches!(result, Err(StoreError::Database(_))));
    assert_eq!(f.balance().await, "10.00000000");
    assert_eq!(f.quota().await, "0.00000000");
    assert_eq!(f.hot_count(&c).await, 0);
    let used: String =
        f.db.query_one(
            "SELECT extra->>'quota_used' FROM accounts WHERE id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(used, "0.9");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn eight_concurrent_clients_apply_one_effect_with_bounded_pool() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let c = f.command("concurrent", 0.25);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let s = s.clone();
        let c = c.clone();
        tasks.spawn(async move { s.apply(&c).await });
    }
    let mut applied = 0;
    while let Some(r) = tasks.join_next().await {
        if r.unwrap().unwrap().applied {
            applied += 1;
        }
    }
    assert_eq!(applied, 1);
    assert_eq!(f.balance().await, "9.75000000");
    assert_eq!(f.quota().await, "0.25000000");
    assert_eq!(f.hot_count(&c).await, 1);
    assert!(s.snapshot().connections <= 4);
    assert_eq!(s.snapshot().admitted, 0);
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn full_admission_refuses_waiters_and_task_cancellation_releases_slot() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits {
        connections: 1,
        admitted: 1,
        ..Default::default()
    });
    let c = f.command("cancel", 0.5);
    f.db.batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let task = {
        let s = s.clone();
        let c = c.clone();
        tokio::spawn(async move { s.apply(&c).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while s.snapshot().admitted == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let busy = s.apply(&f.command("busy", 0.1)).await;
    task.abort();
    let _ = task.await;
    f.db.batch_execute("ROLLBACK").await.unwrap();
    assert!(matches!(busy, Err(StoreError::Busy)));
    assert_eq!(s.snapshot().admitted, 0);
    assert_eq!(f.hot_count(&c).await, 0);
    assert!(s.apply(&c).await.unwrap().applied);
    assert_eq!(f.balance().await, "9.50000000");
}
#[tokio::test]
#[ignore = "requires opt-in disposable local PostgreSQL"]
async fn operation_timeout_discards_client_and_original_identity_is_retryable() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits {
        connections: 1,
        admitted: 1,
        operation_timeout: Duration::from_millis(400),
        statement_timeout: Duration::from_secs(2),
        ..Default::default()
    });
    let c = f.command("timeout", 0.5);
    f.db.batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let result = s.apply(&c).await;
    f.db.batch_execute("ROLLBACK").await.unwrap();
    assert!(matches!(result, Err(StoreError::OutcomeUnknown)));
    assert_eq!(s.snapshot().admitted, 0);
    assert_eq!(f.hot_count(&c).await, 0);
    assert!(s.apply(&c).await.unwrap().applied);
    assert_eq!(f.balance().await, "9.50000000");
}
