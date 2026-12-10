//! Independently reviewed migration edge-case regressions.
use super::*;

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn ledger_insert_failure_rolls_back_normal_ddl() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE schema_migrations(filename text PRIMARY KEY CHECK(filename <> '001_fail.sql'), checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT NOW())").await.unwrap();
    let r = f
        .runner()
        .apply(&[Migration::new(
            "001_fail.sql",
            "CREATE TABLE rollback_record_probe(n int)",
        )])
        .await;
    assert!(matches!(r, Err(Error::Database(code)) if code == "23514"));
    assert!(!f.exists("rollback_record_probe").await);
    assert_eq!(f.count().await, 0);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn ledger_insert_failure_keeps_notx_index() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE schema_migrations(filename text PRIMARY KEY CHECK(filename <> '001_fail_notx.sql'), checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT NOW()); CREATE TABLE record_index_probe(n int)").await.unwrap();
    let r = f.runner().apply(&[Migration::new("001_fail_notx.sql", "CREATE INDEX CONCURRENTLY IF NOT EXISTS record_persisted_index ON record_index_probe(n)")]).await;
    assert!(matches!(r, Err(Error::Database(code)) if code == "23514"));
    assert!(f.exists("record_persisted_index").await);
    assert_eq!(f.count().await, 0);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn all_notx_statements_validate_before_execution() {
    let f = Fixture::new().await;
    f.db.batch_execute("CREATE TABLE validation_probe(n int)")
        .await
        .unwrap();
    let r = f.runner().apply(&[Migration::new("001_validate_notx.sql", "CREATE INDEX CONCURRENTLY IF NOT EXISTS validation_first_index ON validation_probe(n); UPDATE validation_probe SET n=2;")]).await;
    assert!(matches!(r, Err(Error::InvalidMode)));
    assert!(!f.exists("validation_first_index").await);
    assert_eq!(f.count().await, 0);
}
