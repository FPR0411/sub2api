//! Fixed, opt-in local PostgreSQL16 API-key authentication repository tests.
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sub2api_store::{
    LocalStore, StoreLimits,
    api_key::{ApiKeyError, MAX_API_KEY_CREDENTIAL_BYTES},
};
use tokio::task::JoinHandle;
use tokio_postgres::{Client, Config, NoTls};

const DATABASE: &str = "sub2api_rust_apikey_test";
fn config(reader: bool) -> Config {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(55432)
        .user("postgres")
        .dbname(DATABASE)
        .application_name(if reader {
            "sub2api-rust-apikey-reader"
        } else {
            "sub2api-rust-apikey-fixture"
        })
        .options("-c timezone=UTC");
    c
}
struct Fixture {
    db: Client,
    drivers: Vec<JoinHandle<()>>,
    prefix: String,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for driver in &self.drivers {
            driver.abort();
        }
    }
}
impl Fixture {
    async fn new() -> Self {
        assert_eq!(
            std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref(),
            Ok("1"),
            "explicit local database test opt-in required"
        );
        let (db, conn) = config(false)
            .connect(NoTls)
            .await
            .expect("fixed disposable api key database must be running");
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let row = db.query_one("SELECT current_database(),current_user,host(inet_server_addr()),inet_server_port(),(SELECT count(*) FROM public.schema_migrations)", &[]).await.unwrap();
        assert_eq!(row.get::<_, String>(0), DATABASE);
        assert_eq!(row.get::<_, String>(1), "postgres");
        assert_eq!(row.get::<_, String>(2), "127.0.0.1");
        assert_eq!(row.get::<_, i32>(3), 55432);
        assert_eq!(row.get::<_, i64>(4), 306);
        Self {
            db,
            drivers: vec![driver],
            prefix: format!(
                "rust-apikey-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ),
        }
    }
    async fn user(&self, status: &str) -> i64 {
        let email = format!("{}-user-{}@example.invalid", self.prefix, status);
        self.db
            .query_one(
                "INSERT INTO public.users(email,password_hash,username,status,role,balance,frozen_balance,total_recharged,concurrency) VALUES($1,'synthetic-not-a-real-hash',$2,$3,'user',12.34000000,0.5,1.25,7) RETURNING id",
                &[&email, &self.prefix, &status],
            )
            .await
            .unwrap()
            .get(0)
    }
    async fn group(&self, status: &str) -> i64 {
        self.db
            .query_one(
                "INSERT INTO public.groups(name,status,platform,subscription_type,rate_multiplier,rpm_limit) VALUES($1,$2,'openai','',1.25000000,120) RETURNING id",
                &[&format!("{}-group-{status}", self.prefix), &status],
            )
            .await
            .unwrap()
            .get(0)
    }
    async fn key(&self, user_id: i64, credential: &str, status: &str, group: Option<i64>) -> i64 {
        self.db
            .query_one(
                "INSERT INTO public.api_keys(user_id,key,name,group_id,status,quota,quota_used,usage_5h,usage_1d,usage_7d,rate_limit_5h,rate_limit_1d,rate_limit_7d,ip_whitelist,ip_blacklist,expires_at) VALUES($1,$2,$3,$4,$5,5.00000000,0.00000000,0.01000000,0,0,1.00000000,2.00000000,3.00000000,'[\"10.0.0.0/8\"]'::jsonb,'[]'::jsonb,NOW()+INTERVAL '1 day') RETURNING id",
                &[
                    &user_id,
                    &credential,
                    &format!("key-{status}"),
                    &group,
                    &status,
                ],
            )
            .await
            .unwrap()
            .get(0)
    }
    async fn cleanup(&self) {
        let pattern = format!("{}-%", self.prefix);
        for sql in [
            "DELETE FROM public.api_keys WHERE name LIKE $1",
            "DELETE FROM public.groups WHERE name LIKE $1",
            "DELETE FROM public.users WHERE email LIKE $1",
        ] {
            let _ = self.db.execute(sql, &[&pattern]).await;
        }
    }
    fn store(&self, limits: StoreLimits) -> LocalStore {
        LocalStore::new_local(config(true), limits).unwrap()
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn live_key_joins_exact_user_and_group_values() {
    let f = Fixture::new().await;
    let user = f.user("active").await;
    let group = f.group("active").await;
    let credential = format!("sk-{}-main", f.prefix);
    let key = f.key(user, &credential, "active", Some(group)).await;
    let found = f
        .store(StoreLimits::default())
        .api_key_auth(&credential)
        .await
        .unwrap();
    assert_eq!(found.key_id, key);
    assert_eq!(found.user_id, user);
    assert_eq!(found.group_id, Some(group));
    assert_eq!(found.status, "active");
    assert_eq!(found.quota.as_deref(), Some("5.00000000"));
    assert_eq!(found.quota_used, "0.00000000");
    assert_eq!(found.rate_limit_5h.as_deref(), Some("1.00000000"));
    assert_eq!(found.usage_5h, "0.01000000");
    assert_eq!(found.user_status, "active");
    assert_eq!(found.user_balance, "12.34000000");
    assert_eq!(found.user_concurrency, 7);
    assert_eq!(
        found.ip_whitelist_json.as_deref(),
        Some(r#"["10.0.0.0/8"]"#)
    );
    let joined = found.group.clone().expect("live group must be joined");
    assert_eq!(joined.id, group);
    assert_eq!(joined.rate_multiplier.as_deref(), Some("1.2500"));
    assert_eq!(joined.rpm_limit, Some(120));
    assert!(found.expires_at.is_some());
    // Debug must never reveal the credential or other stored secrets.
    let text = format!("{:?}{:?}", found, joined);
    assert!(!text.contains(&credential));
    assert!(!text.contains("12.34000000"));

    // Exact equality: no trimming or case-folding of the credential.
    for variant in [
        format!(" {credential}"),
        credential.to_uppercase(),
        credential.trim_end().to_string() + "x",
    ] {
        assert!(matches!(
            f.store(StoreLimits::default()).api_key_auth(&variant).await,
            Err(ApiKeyError::Missing)
        ));
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn soft_deleted_key_user_and_group_are_distinguished() {
    let f = Fixture::new().await;
    let store = f.store(StoreLimits::default());
    let user = f.user("active").await;
    let deleted_user = f.user("deleted").await;
    let group = f.group("active").await;
    let deleted_group = f.group("deleted").await;
    let deleted_key = format!("sk-{}-deleted-key", f.prefix);
    let key_deleted = f.key(user, &deleted_key, "active", Some(group)).await;
    let user_key = format!("sk-{}-deleted-user", f.prefix);
    f.key(deleted_user, &user_key, "active", None).await;
    let group_key = format!("sk-{}-deleted-group", f.prefix);
    let key_group = f.key(user, &group_key, "active", Some(deleted_group)).await;

    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&key_deleted],
    )
    .await
    .unwrap();
    assert!(matches!(
        store.api_key_auth(&deleted_key).await,
        Err(ApiKeyError::Missing)
    ));
    f.db.execute(
        "UPDATE public.users SET deleted_at=NOW() WHERE id=$1",
        &[&deleted_user],
    )
    .await
    .unwrap();
    assert!(matches!(
        store.api_key_auth(&user_key).await,
        Err(ApiKeyError::Missing)
    ));
    // A soft-deleted group leaves the key usable with no joined group, but the
    // stored group_id is preserved exactly.
    f.db.execute(
        "UPDATE public.groups SET deleted_at=NOW() WHERE id=$1",
        &[&deleted_group],
    )
    .await
    .unwrap();
    let found = store.api_key_auth(&group_key).await.unwrap();
    assert_eq!(found.key_id, key_group);
    assert_eq!(found.group_id, Some(deleted_group));
    assert!(found.group.is_none());
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_statuses_are_returned_for_caller_policy() {
    let f = Fixture::new().await;
    let user = f.user("disabled").await;
    let group = f.group("disabled").await;
    let credential = format!("sk-{}-disabled", f.prefix);
    f.key(user, &credential, "disabled", Some(group)).await;
    let found = f
        .store(StoreLimits::default())
        .api_key_auth(&credential)
        .await
        .unwrap();
    // Repository returns data; the transport must decide the HTTP status.
    assert_eq!(found.status, "disabled");
    assert_eq!(found.user_status, "disabled");
    assert_eq!(found.group.as_ref().unwrap().status, "disabled");
    assert_eq!(found.group.as_ref().unwrap().id, group);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_and_oversized_inputs_are_bounded_errors() {
    let f = Fixture::new().await;
    let store = f.store(StoreLimits::default());
    assert!(matches!(
        store.api_key_auth("").await,
        Err(ApiKeyError::InvalidInput)
    ));
    assert!(matches!(
        store
            .api_key_auth(&"k".repeat(MAX_API_KEY_CREDENTIAL_BYTES + 1))
            .await,
        Err(ApiKeyError::InvalidInput)
    ));
    assert!(matches!(
        store.api_key_auth("sk-never-stored-here").await,
        Err(ApiKeyError::Missing)
    ));
    // A stored oversized IP list must be refused, not truncated or returned.
    let user = f.user("active").await;
    let credential = format!("sk-{}-oversize", f.prefix);
    let key = f.key(user, &credential, "active", None).await;
    let big = format!("[{}]", vec!["\"10.0.0.0/8\""; 4096].join(","));
    f.db.execute(
        "UPDATE public.api_keys SET ip_whitelist=$2::text::jsonb WHERE id=$1",
        &[&key, &big],
    )
    .await
    .unwrap();
    assert!(matches!(
        store.api_key_auth(&credential).await,
        Err(ApiKeyError::DataLimit)
    ));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_key_returns_the_finished_read_connection_to_the_pool() {
    let f = Fixture::new().await;
    let store = f.store(StoreLimits {
        connections: 1,
        admitted: 1,
        ..StoreLimits::default()
    });
    let credential = format!("sk-{}-missing", f.prefix);
    let result = store.api_key_auth(&credential).await;
    let pool = store.snapshot();
    assert!(matches!(result, Err(ApiKeyError::Missing)), "{result:?}");
    assert_eq!(pool.admitted, 0);
    assert_eq!(
        pool.available, 1,
        "a normal key miss must not discard the DB connection"
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancellation_and_deadlines_do_not_leak_pool_admission() {
    let f = Fixture::new().await;
    let limited = StoreLimits {
        connections: 1,
        admitted: 1,
        acquire_timeout: Duration::from_millis(500),
        operation_timeout: Duration::from_millis(500),
        statement_timeout: Duration::from_millis(500),
    };
    let store = f.store(limited);
    // Read-only transaction on an available connection must succeed; repeated
    // calls prove the same lease is recycled under the bounded policy.
    for attempt in 0..3 {
        let result = store.api_key_auth("sk-absent").await;
        assert!(
            matches!(result, Err(ApiKeyError::Missing)),
            "attempt {attempt}: {result:?}"
        );
    }
    // A permit is always released when the future is dropped before completion.
    let future = store.api_key_auth("sk-absent");
    drop(future);
    assert!(matches!(
        store.api_key_auth("sk-absent").await,
        Err(ApiKeyError::Missing)
    ));
    f.cleanup().await;
}
