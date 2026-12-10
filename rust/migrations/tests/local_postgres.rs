//! Destructive only within the fixed, explicitly opted-in disposable database.
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use sub2api_migrations::{Error, Limits, LocalMigrator, Migration, checksum};
use tokio::{
    sync::{Mutex, OwnedMutexGuard},
    task::JoinHandle,
};
use tokio_postgres::{Client, Config, NoTls};
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn all_seven_known_repairs_rebuild_invalid_indexes_but_leave_valid_ones_untouched() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE repair_probe(a int);INSERT INTO repair_probe VALUES(1),(1);CREATE TABLE payment_orders(out_trade_no text)").await.unwrap();
    let cases: [(&str, &[&str]); 7] = [
        (
            "120_enforce_payment_orders_out_trade_no_unique_notx.sql",
            &["paymentorder_out_trade_no_unique"],
        ),
        (
            "153_scheduler_outbox_pending_dedup_key_index_notx.sql",
            &["idx_scheduler_outbox_pending_dedup_key"],
        ),
        (
            "174_add_usage_logs_api_key_latest_ip_index_notx.sql",
            &["idx_usage_logs_api_key_latest_ip"],
        ),
        (
            "195_add_usage_log_upstream_model_mismatch_index_notx.sql",
            &["idx_usage_logs_upstream_model_mismatch_created_at"],
        ),
        (
            "226_add_usage_log_effective_model_indexes_notx.sql",
            &[
                "idx_usage_logs_effective_requested_model_created",
                "idx_usage_logs_effective_upstream_model_created",
            ],
        ),
        (
            "233_add_usage_log_upstream_request_id_index_notx.sql",
            &["idx_usage_logs_upstream_request_id"],
        ),
        (
            "249_add_usage_logs_api_key_cost_index_notx.sql",
            &["idx_usage_logs_api_key_created_cost"],
        ),
    ];
    for (name, indexes) in cases {
        let mut old = vec![];
        let mut sql = String::new();
        for index in indexes {
            let err =
                f.db.batch_execute(&format!(
                    "CREATE UNIQUE INDEX CONCURRENTLY {index} ON repair_probe(a)"
                ))
                .await
                .unwrap_err();
            assert_eq!(err.code().unwrap().code(), "23505");
            let row=f.db.query_one("SELECT c.oid,i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid WHERE c.relname=$1",&[index]).await.unwrap();
            old.push(row.get::<_, u32>(0));
            assert!(!row.get::<_, bool>(1));
            sql.push_str(&format!(
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS {index} ON repair_probe(a);"
            ));
        }
        let m = Migration::new(name, &sql);
        assert_eq!(
            f.runner()
                .apply(std::slice::from_ref(&m))
                .await
                .unwrap()
                .applied,
            1
        );
        let mut valid = vec![];
        for (j, index) in indexes.iter().enumerate() {
            let row=f.db.query_one("SELECT c.oid,i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid WHERE c.relname=$1",&[index]).await.unwrap();
            let oid = row.get::<_, u32>(0);
            assert_ne!(oid, old[j], "{name} must repair invalid {index}");
            assert!(row.get::<_, bool>(1));
            valid.push(oid);
        }
        f.db.execute("DELETE FROM schema_migrations WHERE filename=$1", &[&name])
            .await
            .unwrap();
        assert_eq!(f.runner().apply(&[m]).await.unwrap().applied, 1);
        for (j, index) in indexes.iter().enumerate() {
            let oid: u32 =
                f.db.query_one("SELECT oid FROM pg_class WHERE relname=$1", &[index])
                    .await
                    .unwrap()
                    .get(0);
            assert_eq!(oid, valid[j], "valid index may not be rebuilt");
        }
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn payment_duplicate_precheck_runs_before_invalid_index_cleanup() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE payment_orders(out_trade_no text);INSERT INTO payment_orders VALUES('dup'),('dup'),(''),(''),(NULL),(NULL)").await.unwrap();
    let err=f.db.batch_execute("CREATE UNIQUE INDEX CONCURRENTLY paymentorder_out_trade_no_unique ON payment_orders(out_trade_no)").await.unwrap_err();
    assert_eq!(err.code().unwrap().code(), "23505");
    let oid: u32 =
        f.db.query_one(
            "SELECT oid FROM pg_class WHERE relname='paymentorder_out_trade_no_unique'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let m = Migration::new(
        "120_enforce_payment_orders_out_trade_no_unique_notx.sql",
        "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS paymentorder_out_trade_no_unique ON payment_orders(out_trade_no) WHERE out_trade_no<>''",
    );
    assert!(matches!(
        f.runner().apply(std::slice::from_ref(&m)).await,
        Err(Error::DuplicatePayments)
    ));
    assert_eq!(f.count().await, 0);
    let still: u32 =
        f.db.query_one(
            "SELECT oid FROM pg_class WHERE relname='paymentorder_out_trade_no_unique'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(still, oid);
    f.db.batch_execute("DELETE FROM payment_orders WHERE ctid IN(SELECT ctid FROM payment_orders WHERE out_trade_no='dup' LIMIT 1)").await.unwrap();
    assert_eq!(f.runner().apply(&[m]).await.unwrap().applied, 1);
    let row=f.db.query_one("SELECT c.oid,i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid WHERE c.relname='paymentorder_out_trade_no_unique'",&[]).await.unwrap();
    assert_ne!(row.get::<_, u32>(0), oid);
    assert!(row.get::<_, bool>(1));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn full_unchanged_306_file_chain_applies_and_reopens_with_original_ids_and_checksums() {
    let f = Fixture::new().await;
    let files = sub2api_migrations::embedded_catalog();
    assert_eq!(files.len(), 306);
    let result = f.runner().apply(&files).await.unwrap();
    assert_eq!(result.applied, 306);
    assert_eq!(f.count().await, 306);
    let email = "migration-synthetic@example.invalid";
    let id:i64=f.db.query_one("INSERT INTO users(email,password_hash,balance) VALUES($1,'not-a-real-hash',1.23456789) RETURNING id",&[&email]).await.unwrap().get(0);
    let rerun = f.runner().apply(&files).await.unwrap();
    assert_eq!(rerun.applied, 0);
    assert_eq!(rerun.skipped, 306);
    let row =
        f.db.query_one(
            "SELECT id,balance::text FROM users WHERE email=$1",
            &[&email],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), id);
    assert_eq!(row.get::<_, String>(1), "1.23456789");
    for m in &files {
        let recorded: String =
            f.db.query_one(
                "SELECT checksum FROM schema_migrations WHERE filename=$1",
                &[&m.name],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(recorded, checksum(&m.sql));
    }
    let atlas: String =
        f.db.query_one("SELECT version FROM atlas_schema_revisions", &[])
            .await
            .unwrap()
            .get(0);
    assert_eq!(atlas, "252_channel_pricing_ultrafast_multiplier");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn parallel_instances_serialize_one_application_and_one_replay() {
    let f = Fixture::new().await;
    let a = f.runner();
    let b = f.runner();
    let c = [Migration::new(
        "001_once.sql",
        "CREATE TABLE once_probe(n int);INSERT INTO once_probe VALUES(1);SELECT pg_sleep(0.15)",
    )];
    let (a, b) = tokio::join!(a.apply(&c), b.apply(&c));
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a.applied + b.applied, 1);
    assert_eq!(a.skipped + b.skipped, 1);
    let n: i64 =
        f.db.query_one("SELECT count(*) FROM once_probe", &[])
            .await
            .unwrap()
            .get(0);
    assert_eq!(n, 1);
    assert_eq!(f.count().await, 1);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancelling_active_transaction_rolls_back_and_eventually_releases_session_lock() {
    let f = Fixture::new().await;
    let runner = LocalMigrator::new(
        config(),
        Limits {
            statement: Duration::from_secs(30),
            ..Default::default()
        },
    )
    .unwrap();
    let task = tokio::spawn(async move {
        runner
            .apply(&[Migration::new(
                "001_cancel.sql",
                "CREATE TABLE cancel_probe(n int);SELECT pg_sleep(30)",
            )])
            .await
    });
    tokio::time::timeout(Duration::from_secs(2),async {loop {let running:bool=f.db.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND datname=current_database() AND state='active' AND query LIKE '%CREATE TABLE cancel_probe%')",&[]).await.unwrap().get(0);if running{break}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let locked: bool =
                f.db.query_one("SELECT pg_try_advisory_lock($1)", &[&LOCK])
                    .await
                    .unwrap()
                    .get(0);
            if locked {
                f.db.query_one("SELECT pg_advisory_unlock($1)", &[&LOCK])
                    .await
                    .unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!f.exists("cancel_probe").await);
    assert_eq!(f.count().await, 0);
    assert_eq!(
        f.runner()
            .apply(&[Migration::new(
                "001_cancel.sql",
                "CREATE TABLE cancel_probe(n int)"
            )])
            .await
            .unwrap()
            .applied,
        1
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn shared_migrator_rejects_extra_callers_immediately_without_new_connection() {
    let f = Fixture::new().await;
    f.db.query_one("SELECT pg_advisory_lock($1)", &[&LOCK])
        .await
        .unwrap();
    let r = Arc::new(f.runner());
    let task = {
        let r = r.clone();
        tokio::spawn(async move { r.apply(&[Migration::new("001.sql", "SELECT 1")]).await })
    };
    tokio::time::timeout(Duration::from_secs(2),async{loop{let connected:bool=f.db.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND datname=current_database() AND application_name='sub2api-rust-migration-tests' AND query='SELECT pg_try_advisory_lock($1)')",&[]).await.unwrap().get(0);if connected{break}tokio::time::sleep(Duration::from_millis(10)).await;}}).await.unwrap();
    let refused = tokio::time::timeout(
        Duration::from_millis(100),
        r.apply(&[Migration::new("001.sql", "SELECT 1")]),
    )
    .await;
    task.abort();
    let _ = task.await;
    f.db.query_one("SELECT pg_advisory_unlock($1)", &[&LOCK])
        .await
        .unwrap();
    assert!(matches!(refused, Ok(Err(Error::Busy))));
    assert_eq!(
        r.apply(&[Migration::new("001.sql", "SELECT 1")])
            .await
            .unwrap()
            .applied,
        1
    );
}
const LOCK: i64 = 694208311321144027;
static SERIAL: OnceLock<Arc<Mutex<()>>> = OnceLock::new();
fn config() -> Config {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(55432)
        .user("postgres")
        .dbname("sub2api_rust_migration_test")
        .application_name("sub2api-rust-migration-tests");
    c
}
struct Fixture {
    db: Client,
    driver: JoinHandle<()>,
    _serial: OwnedMutexGuard<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl Fixture {
    async fn new() -> Self {
        assert_eq!(std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref(), Ok("1"));
        let serial = SERIAL
            .get_or_init(|| Arc::new(Mutex::new(())))
            .clone()
            .lock_owned()
            .await;
        let (db, c) = config().connect(NoTls).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = c.await;
        });
        let actual: String = db
            .query_one("SELECT current_database()", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(actual, "sub2api_rust_migration_test");
        db.batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
            .await
            .unwrap();
        Self {
            db,
            driver,
            _serial: serial,
        }
    }
    fn runner(&self) -> LocalMigrator {
        LocalMigrator::new(config(), Limits::default()).unwrap()
    }
    async fn exists(&self, name: &str) -> bool {
        self.db
            .query_one("SELECT to_regclass($1) IS NOT NULL", &[&name])
            .await
            .unwrap()
            .get(0)
    }
    async fn count(&self) -> i64 {
        self.db
            .query_one("SELECT count(*) FROM schema_migrations", &[])
            .await
            .unwrap()
            .get(0)
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn fresh_catalog_is_sorted_idempotent_and_latest_blank_file_controls_atlas() {
    let f = Fixture::new().await;
    let c = vec![
        Migration::new("002_insert.sql", "INSERT INTO order_probe VALUES(7)"),
        Migration::new("001_create.sql", "CREATE TABLE order_probe(n int)"),
        Migration::new("999_blank.sql", " \t\n"),
    ];
    let r = f.runner().apply(&c).await.unwrap();
    assert_eq!((r.applied, r.skipped, r.empty), (2, 0, 1));
    assert_eq!(f.count().await, 2);
    let n: i32 =
        f.db.query_one("SELECT n FROM order_probe", &[])
            .await
            .unwrap()
            .get(0);
    assert_eq!(n, 7);
    let row=f.db.query_one("SELECT version,description,type,applied,total,execution_time,hash,error IS NULL AND error_stmt IS NULL AND partial_hashes IS NULL AND operator_version IS NULL FROM atlas_schema_revisions",&[]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "999_blank");
    assert_eq!(row.get::<_, String>(1), "999_blank");
    for i in 2..5 {
        assert_eq!(row.get::<_, i32>(i), if i == 2 { 1 } else { 0 });
    }
    assert_eq!(row.get::<_, i64>(5), 0);
    assert_eq!(
        row.get::<_, String>(6),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(row.get::<_, bool>(7));
    let r = f.runner().apply(&c).await.unwrap();
    assert_eq!((r.applied, r.skipped, r.empty), (0, 2, 1));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn normal_file_failure_rolls_back_its_ddl_but_keeps_previous_files_and_atlas() {
    let f = Fixture::new().await;
    let result = f
        .runner()
        .apply(&[
            Migration::new("001_ok.sql", "CREATE TABLE earlier(n int)"),
            Migration::new(
                "002_fail.sql",
                "CREATE TABLE rolled_back(n int);SELECT 1/0;",
            ),
        ])
        .await;
    assert!(matches!(result,Err(Error::Database(code)) if code=="22012"));
    assert!(f.exists("earlier").await);
    assert!(!f.exists("rolled_back").await);
    assert_eq!(f.count().await, 1);
    let version: String =
        f.db.query_one("SELECT version FROM atlas_schema_revisions", &[])
            .await
            .unwrap()
            .get(0);
    assert_eq!(version, "002_fail");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn matching_applied_files_skip_mode_validation_and_payment_precheck() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE schema_migrations(filename text PRIMARY KEY,checksum text NOT NULL,applied_at timestamptz NOT NULL DEFAULT NOW());CREATE TABLE payment_orders(out_trade_no text);INSERT INTO payment_orders VALUES('duplicate'),('duplicate')").await.unwrap();
    let c = vec![
        Migration::new("001_bad.sql", "-- CONCURRENTLY\nSELECT * FROM nonexistent;"),
        Migration::new(
            "002_bad_notx.sql",
            "BEGIN;UPDATE nonexistent SET x=1;COMMIT;",
        ),
        Migration::new(
            "120_enforce_payment_orders_out_trade_no_unique_notx.sql",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS paymentorder_out_trade_no_unique ON payment_orders(out_trade_no)",
        ),
    ];
    for m in &c {
        f.db.execute(
            "INSERT INTO schema_migrations(filename,checksum) VALUES($1,$2)",
            &[&m.name, &checksum(&m.sql)],
        )
        .await
        .unwrap();
    }
    let r = f.runner().apply(&c).await.unwrap();
    assert_eq!(r.skipped, 3);
    assert_eq!(f.count().await, 3);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn checksum_conflict_preserves_original_record_and_historical_whitelist_skips() {
    let f = Fixture::new().await;
    let m = Migration::new(
        "054_drop_legacy_cache_columns.sql",
        include_str!("../../../backend/migrations/054_drop_legacy_cache_columns.sql"),
    );
    f.db.batch_execute("CREATE TABLE schema_migrations(filename text PRIMARY KEY,checksum text NOT NULL,applied_at timestamptz NOT NULL DEFAULT NOW())").await.unwrap();
    let old = "182c193f3359946cf094090cd9e57d5c3fd9abaffbc1e8fc378646b8a6fa12b4";
    f.db.execute(
        "INSERT INTO schema_migrations VALUES($1,$2,NOW())",
        &[&m.name, &old],
    )
    .await
    .unwrap();
    assert_eq!(
        f.runner()
            .apply(std::slice::from_ref(&m))
            .await
            .unwrap()
            .skipped,
        1
    );
    let stored: String =
        f.db.query_one(
            "SELECT checksum FROM schema_migrations WHERE filename=$1",
            &[&m.name],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, old);
    let tampered = Migration::new(&m.name, "SELECT 1;");
    assert!(matches!(
        f.runner().apply(&[tampered]).await,
        Err(Error::Checksum(_))
    ));
    assert_eq!(f.count().await, 1);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn nontransactional_partial_success_retries_without_ledger_until_all_statements_succeed() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE ix_probe(a int)")
        .await
        .unwrap();
    let m = Migration::new(
        "001_indexes_notx.sql",
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_one ON ix_probe(a);CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_two ON ix_probe(b);",
    );
    assert!(
        matches!(f.runner().apply(std::slice::from_ref(&m)).await,Err(Error::Database(code)) if code=="42703")
    );
    assert!(f.exists("ix_one").await);
    assert!(!f.exists("ix_two").await);
    assert_eq!(f.count().await, 0);
    f.db.batch_execute("ALTER TABLE ix_probe ADD COLUMN b int")
        .await
        .unwrap();
    assert_eq!(f.runner().apply(&[m]).await.unwrap().applied, 1);
    assert!(f.exists("ix_two").await);
    assert_eq!(f.count().await, 1);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn empty_source_atlas_uses_empty_hash_and_existing_nonempty_atlas_is_never_rewritten() {
    let f = Fixture::new().await;
    f.runner().apply(&[]).await.unwrap();
    let row =
        f.db.query_one("SELECT version,hash FROM atlas_schema_revisions", &[])
            .await
            .unwrap();
    assert_eq!(row.get::<_, String>(0), "baseline");
    assert_eq!(row.get::<_, String>(1), "");
    f.runner()
        .apply(&[Migration::new("999_new.sql", "SELECT 1")])
        .await
        .unwrap();
    let row =
        f.db.query_one("SELECT version,hash FROM atlas_schema_revisions", &[])
            .await
            .unwrap();
    assert_eq!(row.get::<_, String>(0), "baseline");
    assert_eq!(row.get::<_, String>(1), "");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn lock_wait_timeout_has_no_schema_side_effect_and_release_allows_retry() {
    let f = Fixture::new().await;
    f.db.query_one("SELECT pg_advisory_lock($1)", &[&LOCK])
        .await
        .unwrap();
    let runner = LocalMigrator::new(
        config(),
        Limits {
            lock: Duration::from_millis(150),
            ..Default::default()
        },
    )
    .unwrap();
    let r = runner
        .apply(&[Migration::new("001.sql", "CREATE TABLE lock_probe(n int)")])
        .await;
    f.db.query_one("SELECT pg_advisory_unlock($1)", &[&LOCK])
        .await
        .unwrap();
    assert!(matches!(r, Err(Error::Timeout)));
    assert!(!f.exists("schema_migrations").await);
    assert_eq!(
        runner
            .apply(&[Migration::new("001.sql", "CREATE TABLE lock_probe(n int)")])
            .await
            .unwrap()
            .applied,
        1
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn atlas_removes_only_one_suffix_from_latest_file_name() {
    let f = Fixture::new().await;
    f.runner()
        .apply(&[Migration::new("999_tail.sql.sql", "SELECT 1")])
        .await
        .unwrap();
    let v: String =
        f.db.query_one("SELECT version FROM atlas_schema_revisions", &[])
            .await
            .unwrap()
            .get(0);
    assert_eq!(v, "999_tail.sql");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn atlas_is_not_seeded_when_legacy_table_is_not_in_public() {
    let f = Fixture::new().await;
    f.db.batch_execute(
        "DROP SCHEMA IF EXISTS migration_private CASCADE;CREATE SCHEMA migration_private",
    )
    .await
    .unwrap();
    let mut pg = config();
    pg.options("-csearch_path=migration_private,public");
    let r = LocalMigrator::new(pg, Limits::default()).unwrap();
    r.apply(&[Migration::new("001.sql", "SELECT 1")])
        .await
        .unwrap();
    let atlas = f.exists("migration_private.atlas_schema_revisions").await;
    assert!(f.exists("migration_private.schema_migrations").await);
    f.db.batch_execute("DROP SCHEMA migration_private CASCADE")
        .await
        .unwrap();
    assert!(
        !atlas,
        "Go does not seed Atlas without public.schema_migrations"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn null_legacy_checksum_is_typed_error_not_process_panic() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE schema_migrations(filename text PRIMARY KEY,checksum text,applied_at timestamptz DEFAULT NOW());INSERT INTO schema_migrations VALUES('001.sql',NULL,NOW())").await.unwrap();
    let task = tokio::spawn(async {
        LocalMigrator::new(config(), Limits::default())
            .unwrap()
            .apply(&[Migration::new("001.sql", "SELECT 1")])
            .await
    });
    let r = task.await;
    assert!(
        matches!(r, Ok(Err(Error::Database(_)))),
        "malformed legacy row must not panic: {r:?}"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn total_deadline_cancels_even_when_file_overrides_server_statement_timeout() {
    let f = Fixture::new().await;
    let r = LocalMigrator::new(
        config(),
        Limits {
            total: Duration::from_millis(100),
            statement: Duration::from_secs(30),
            ..Default::default()
        },
    )
    .unwrap();
    let start = tokio::time::Instant::now();
    let result = r
        .apply(&[Migration::new(
            "001_deadline.sql",
            "SET LOCAL statement_timeout=0;CREATE TABLE deadline_probe(n int);SELECT pg_sleep(30)",
        )])
        .await;
    assert!(matches!(result, Err(Error::Timeout)));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "total deadline must not wait for query/unlock response"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let acquired: bool =
                f.db.query_one("SELECT pg_try_advisory_lock($1)", &[&LOCK])
                    .await
                    .unwrap()
                    .get(0);
            if acquired {
                f.db.query_one("SELECT pg_advisory_unlock($1)", &[&LOCK])
                    .await
                    .unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!f.exists("deadline_probe").await);
    assert_eq!(f.count().await, 0);
}
#[path = "local_postgres/review_cases.rs"]
mod review_cases;
