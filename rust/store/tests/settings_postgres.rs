//! Real baseline306 clone only. Opt in with SUB2API_SETTINGS_DB_TESTS=1 and --ignored.
//! All writes and cleanup use exact, unique synthetic keys; no schema changes.
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sub2api_store::{
    LocalStore, StoreError, StoreLimits,
    settings::{SettingWrite, SettingsError, SettingsLimits},
};
use tokio_postgres::{Client, Config, NoTls};

const DATABASE: &str = "sub2api_rust_settings_test";
fn config() -> Config {
    let mut config = Config::new();
    config
        .host("127.0.0.1")
        .port(55432)
        .user("postgres")
        .dbname(DATABASE)
        .application_name("sub2api-rust-settings-tests");
    config
}
struct Fixture {
    db: Client,
    driver: tokio::task::JoinHandle<()>,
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
            std::env::var("SUB2API_SETTINGS_DB_TESTS").as_deref(),
            Ok("1"),
            "explicit settings test opt-in required"
        );
        let (db, connection) = config()
            .connect(NoTls)
            .await
            .expect("lead-created fixed local clone must exist");
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let actual: String = db
            .query_one("SELECT current_database()", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(actual, DATABASE, "refuse any other database");
        let prefix = format!(
            "rust_settings_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        Self { db, driver, prefix }
    }
    fn key(&self, suffix: &str) -> String {
        format!("{}_{}", self.prefix, suffix)
    }
    fn store(&self, limits: StoreLimits) -> LocalStore {
        LocalStore::new_local(config(), limits).unwrap()
    }
    async fn cleanup(&self, keys: &[&str]) {
        // No LIKE/prefix sweep: only names explicitly created by this test.
        self.db
            .execute(
                "DELETE FROM public.settings WHERE key = ANY($1::text[])",
                &[&keys],
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires fixed local settings clone and explicit opt-in"]
async fn roundtrip_missing_empty_upsert_and_delete_match_go_repository() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let repo = s.settings(SettingsLimits::default()).unwrap();
    let key = f.key("roundtrip");
    assert!(matches!(repo.get(&key).await, Err(SettingsError::NotFound)));
    assert!(!repo.is_set(&key).await.unwrap());
    // Go filters accept an empty lookup key; only writes forbid an empty key.
    assert!(matches!(repo.get("").await, Err(SettingsError::NotFound)));
    assert!(repo.get_many(&[""]).await.unwrap().is_empty());
    repo.delete("").await.unwrap();
    repo.set(&key, "").await.unwrap();
    let inserted = repo.get(&key).await;
    assert!(
        inserted.is_ok(),
        "successful set must create a retrievable row, including empty values"
    );
    let inserted = inserted.unwrap();
    assert!(inserted.id() > 0);
    assert_eq!(inserted.key(), key);
    assert_eq!(inserted.value(), "");
    assert!(
        repo.is_set(&key).await.unwrap(),
        "is_set means existence, not nonempty configured policy"
    );
    assert_eq!(repo.get_value(&key).await.unwrap().expose(), "");
    let value = "  synthetic-secret-' SQL $1 🦀\nno normalization  ";
    repo.set(&key, value).await.unwrap();
    let changed = repo.get(&key).await.unwrap();
    assert_eq!(changed.id(), inserted.id(), "upsert must preserve identity");
    assert_eq!(changed.value(), value);
    assert!(changed.updated_at() >= inserted.updated_at());
    let saved: SystemTime =
        f.db.query_one(
            "SELECT updated_at FROM public.settings WHERE key=$1",
            &[&key],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(changed.updated_at(), saved);
    for debug in [
        format!("{changed:?}"),
        format!("{:?}", repo.get_value(&key).await.unwrap()),
        format!("{:?}", SettingWrite::new(&key, value)),
    ] {
        assert!(!debug.contains(value));
        assert!(!debug.contains(&key));
        assert!(debug.contains("REDACTED"));
    }
    repo.delete(&key).await.unwrap();
    repo.delete(&key).await.unwrap();
    assert!(matches!(repo.get(&key).await, Err(SettingsError::NotFound)));
    assert!(!repo.is_set(&key).await.unwrap());
    f.cleanup(&[&key]).await;
}

#[tokio::test]
#[ignore = "requires fixed local settings clone and explicit opt-in"]
async fn batches_omit_missing_preserve_empty_share_timestamp_and_are_atomic() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let repo = s.settings(SettingsLimits::default()).unwrap();
    let a = f.key("a");
    let b = f.key("b");
    let missing = f.key("absent");
    repo.set_many(&[SettingWrite::new(&a, "alpha"), SettingWrite::new(&b, "")])
        .await
        .unwrap();
    let first = repo.get(&a).await.unwrap();
    assert_eq!(first.updated_at(), repo.get(&b).await.unwrap().updated_at());
    let values = repo.get_many(&[&b, &missing, &a, &a]).await.unwrap();
    assert_eq!(values.len(), 2);
    assert_eq!(values.get(&a), Some("alpha"));
    assert_eq!(values.get(&b), Some(""));
    assert_eq!(values.get(&missing), None);
    assert!(!format!("{values:?}").contains("alpha"));
    let all = repo.get_all().await.unwrap();
    assert_eq!(all.get(&a), Some("alpha"));
    assert_eq!(all.get(&b), Some(""));
    assert!(repo.get_many(&[]).await.unwrap().is_empty());
    repo.set_many(&[]).await.unwrap();
    repo.set_many(&[
        SettingWrite::new(&a, "new"),
        SettingWrite::new(&b, "second"),
    ])
    .await
    .unwrap();
    assert_eq!(repo.get(&a).await.unwrap().id(), first.id());
    assert_eq!(
        repo.get(&a).await.unwrap().updated_at(),
        repo.get(&b).await.unwrap().updated_at()
    );
    let error = repo
        .set_many(&[
            SettingWrite::new(&a, "must-not-commit"),
            SettingWrite::new("", "invalid"),
        ])
        .await;
    assert!(matches!(error, Err(SettingsError::EmptyKey)));
    assert_eq!(repo.get_value(&a).await.unwrap().expose(), "new");
    assert!(matches!(
        repo.set_many(&[SettingWrite::new(&a, "1"), SettingWrite::new(&a, "2")])
            .await,
        Err(SettingsError::DuplicateKey)
    ));
    f.cleanup(&[&a, &b]).await;
}

#[tokio::test]
#[ignore = "requires fixed local settings clone and explicit opt-in"]
async fn input_and_read_limits_reject_without_truncation_or_partial_writes() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let base = SettingsLimits::default();
    let repo = s.settings(base).unwrap();
    let a = f.key("limit_a");
    let b = f.key("limit_b");
    assert!(matches!(
        repo.set(&"k".repeat(101), "x").await,
        Err(SettingsError::KeyTooLarge)
    ));
    assert!(matches!(
        repo.set(&"é".repeat(51), "x").await,
        Err(SettingsError::KeyTooLarge)
    ));
    assert!(matches!(
        repo.set("", "x").await,
        Err(SettingsError::EmptyKey)
    ));
    assert!(matches!(
        repo.set(&a, "bad\0secret").await,
        Err(SettingsError::InvalidText)
    ));
    let small = s
        .settings(SettingsLimits {
            value_bytes: 4,
            ..base
        })
        .unwrap();
    assert!(matches!(
        small.set(&a, "12345").await,
        Err(SettingsError::ValueTooLarge)
    ));
    small.set(&a, "🦀").await.unwrap();
    assert_eq!(small.get_value(&a).await.unwrap().expose(), "🦀");
    let aggregate = s
        .settings(SettingsLimits {
            input_bytes: a.len() + 3,
            ..base
        })
        .unwrap();
    assert!(matches!(
        aggregate.set(&a, "1234").await,
        Err(SettingsError::InputTooLarge)
    ));
    let one = s
        .settings(SettingsLimits {
            query_rows: 1,
            ..base
        })
        .unwrap();
    assert!(matches!(
        one.set_many(&[SettingWrite::new(&a, "x"), SettingWrite::new(&b, "y")])
            .await,
        Err(SettingsError::TooManyInputs)
    ));
    assert!(matches!(
        one.get_many(&[&a, &b]).await,
        Err(SettingsError::TooManyInputs)
    ));
    repo.set(&b, "12345").await.unwrap();
    assert!(matches!(
        small.get(&b).await,
        Err(SettingsError::ValueTooLarge)
    ));
    assert!(matches!(
        small.get_many(&[&a, &b]).await,
        Err(SettingsError::ValueTooLarge)
    ));
    assert!(matches!(
        one.get_all().await,
        Err(SettingsError::TooManyRows)
    ));
    let output = s
        .settings(SettingsLimits {
            output_bytes: a.len() + b.len() + 8,
            ..base
        })
        .unwrap();
    assert!(matches!(
        output.get_many(&[&a, &b]).await,
        Err(SettingsError::OutputTooLarge)
    ));
    assert_eq!(repo.get_value(&b).await.unwrap().expose(), "12345");
    // Exact schema limit, no character-based relaxation of Go's byte cap.
    let boundary = format!("{}{}", f.prefix, "k".repeat(100 - f.prefix.len()));
    repo.set(&boundary, "boundary").await.unwrap();
    assert_eq!(
        repo.get_value(&boundary).await.unwrap().expose(),
        "boundary"
    );
    f.cleanup(&[&a, &b, &boundary]).await;
}

#[tokio::test]
#[ignore = "requires fixed local settings clone and explicit opt-in"]
async fn stored_oversize_rows_are_rejected_not_returned_as_partial_values() {
    let f = Fixture::new().await;
    let s = f.store(StoreLimits::default());
    let a = f.key("legacy");
    f.db.execute(
        "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,now())",
        &[&a, &"synthetic-old-large-value"],
    )
    .await
    .unwrap();
    let repo = s
        .settings(SettingsLimits {
            value_bytes: 8,
            ..SettingsLimits::default()
        })
        .unwrap();
    assert!(matches!(
        repo.get(&a).await,
        Err(SettingsError::ValueTooLarge)
    ));
    assert!(matches!(
        repo.get_all().await,
        Err(SettingsError::ValueTooLarge)
    ));
    assert!(repo.is_set(&a).await.unwrap());
    f.cleanup(&[&a]).await;
}

async fn wait_for_blocked(db: &impl tokio_postgres::GenericClient) {
    tokio::time::timeout(Duration::from_secs(3),async {
        loop {
            let blocked: bool = db.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='sub2api-rust-settings-tests' AND wait_event_type='Lock' AND pid<>pg_backend_pid())", &[]).await.unwrap().get(0);
            if blocked { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("repository must reach blocked SQL");
}

#[tokio::test]
#[ignore = "requires fixed local settings clone and explicit opt-in"]
async fn cancellation_quarantines_clients_releases_admission_and_rolls_back() {
    let mut f = Fixture::new().await;
    let s = f.store(StoreLimits {
        connections: 1,
        admitted: 1,
        ..StoreLimits::default()
    });
    let key = f.key("cancel");
    s.settings(SettingsLimits::default())
        .unwrap()
        .set(&key, "before")
        .await
        .unwrap();
    let tx = f.db.transaction().await.unwrap();
    tx.execute(
        "UPDATE public.settings SET value=value WHERE key=$1",
        &[&key],
    )
    .await
    .unwrap();
    let worker = {
        let s = s.clone();
        let key = key.clone();
        tokio::spawn(async move {
            s.settings(SettingsLimits::default())
                .unwrap()
                .set(&key, "must-rollback")
                .await
        })
    };
    wait_for_blocked(&tx).await;
    assert!(matches!(
        s.settings(SettingsLimits::default())
            .unwrap()
            .get(&key)
            .await,
        Err(SettingsError::Store(StoreError::Busy))
    ));
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert_eq!(s.snapshot().admitted, 0);
    tx.rollback().await.unwrap();
    let repo = s.settings(SettingsLimits::default()).unwrap();
    assert_eq!(repo.get_value(&key).await.unwrap().expose(), "before");
    repo.set(&key, "after").await.unwrap();
    assert_eq!(repo.get_value(&key).await.unwrap().expose(), "after");
    // Also cancel a blocked read, not just a write.
    let tx = f.db.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE public.settings IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let worker = {
        let s = s.clone();
        let key = key.clone();
        tokio::spawn(async move {
            s.settings(SettingsLimits::default())
                .unwrap()
                .get(&key)
                .await
        })
    };
    wait_for_blocked(&tx).await;
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert_eq!(s.snapshot().admitted, 0);
    tx.rollback().await.unwrap();
    assert_eq!(repo.get_value(&key).await.unwrap().expose(), "after");
    f.cleanup(&[&key]).await;
}

#[tokio::test]
#[ignore = "requires fixed local settings clone and explicit opt-in"]
async fn statement_and_operation_deadlines_return_errors_never_defaults() {
    let mut f = Fixture::new().await;
    let key = f.key("timeouts");
    let normal = f.store(StoreLimits::default());
    let fresh = f.key("atomic_fresh");
    normal
        .settings(SettingsLimits::default())
        .unwrap()
        .set(&key, "before")
        .await
        .unwrap();
    for client_deadline in [false, true] {
        let limits = StoreLimits {
            connections: 1,
            admitted: 1,
            statement_timeout: if client_deadline {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(80)
            },
            operation_timeout: if client_deadline {
                Duration::from_millis(80)
            } else {
                Duration::from_secs(2)
            },
            ..StoreLimits::default()
        };
        let s = f.store(limits);
        let tx = f.db.transaction().await.unwrap();
        tx.execute(
            "UPDATE public.settings SET value=value WHERE key=$1",
            &[&key],
        )
        .await
        .unwrap();
        let error = s
            .settings(SettingsLimits::default())
            .unwrap()
            .set_many(&[
                SettingWrite::new(&fresh, "new-row-must-rollback"),
                SettingWrite::new(&key, "must-not-default"),
            ])
            .await
            .unwrap_err();
        if client_deadline {
            assert!(matches!(error, SettingsError::OutcomeUnknown));
        } else {
            assert!(
                matches!(error,SettingsError::Store(StoreError::Database(ref state)) if state=="57014")
            );
        }
        let text = format!("{error:?} {error}");
        assert!(!text.contains(&key));
        assert!(!text.contains("must-not-default"));
        assert!(!text.contains("UPDATE"));
        assert_eq!(s.snapshot().admitted, 0);
        tx.rollback().await.unwrap();
        let repo = s.settings(SettingsLimits::default()).unwrap();
        assert_eq!(repo.get_value(&key).await.unwrap().expose(), "before");
        assert!(
            !repo.is_set(&fresh).await.unwrap(),
            "failed atomic batch must not leave its first insert behind"
        );
    }
    // A read blocked by a table lock also obeys the server statement deadline.
    let s = f.store(StoreLimits {
        statement_timeout: Duration::from_millis(80),
        ..StoreLimits::default()
    });
    let tx = f.db.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE public.settings IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    assert!(
        matches!(s.settings(SettingsLimits::default()).unwrap().get(&key).await,Err(SettingsError::Store(StoreError::Database(ref state))) if state=="57014")
    );
    assert_eq!(s.snapshot().admitted, 0);
    tx.rollback().await.unwrap();
    assert_eq!(
        s.settings(SettingsLimits::default())
            .unwrap()
            .get_value(&key)
            .await
            .unwrap()
            .expose(),
        "before"
    );
    f.cleanup(&[&key, &fresh]).await;
}

#[tokio::test]
#[ignore = "requires fixed local settings clone and explicit opt-in"]
async fn acquisition_is_bounded_while_another_settings_operation_holds_the_pool() {
    let mut f = Fixture::new().await;
    let s = f.store(StoreLimits {
        connections: 1,
        admitted: 2,
        acquire_timeout: Duration::from_millis(80),
        ..StoreLimits::default()
    });
    let key = f.key("acquire");
    s.settings(SettingsLimits::default())
        .unwrap()
        .set(&key, "before")
        .await
        .unwrap();
    let tx = f.db.transaction().await.unwrap();
    tx.execute(
        "UPDATE public.settings SET value=value WHERE key=$1",
        &[&key],
    )
    .await
    .unwrap();
    let worker = {
        let s = s.clone();
        let key = key.clone();
        tokio::spawn(async move {
            s.settings(SettingsLimits::default())
                .unwrap()
                .set(&key, "must-rollback")
                .await
        })
    };
    wait_for_blocked(&tx).await;
    assert!(matches!(
        s.settings(SettingsLimits::default())
            .unwrap()
            .get(&key)
            .await,
        Err(SettingsError::Store(StoreError::AcquireTimeout))
    ));
    assert_eq!(s.snapshot().admitted, 1);
    // Acquisition timeout must release only the waiting caller's admission.
    // Let the existing holder finish; quarantine/reconnect is independently
    // tested above with the normal store deadline, not this artificial 80ms cap.
    tx.rollback().await.unwrap();
    worker.await.unwrap().unwrap();
    assert_eq!(s.snapshot().admitted, 0);
    assert_eq!(s.snapshot().available, 1);
    assert_eq!(
        s.settings(SettingsLimits::default())
            .unwrap()
            .get_value(&key)
            .await
            .unwrap()
            .expose(),
        "must-rollback"
    );
    f.cleanup(&[&key]).await;
}

#[tokio::test]
async fn invalid_resource_limits_and_empty_batches_do_not_require_a_database() {
    let s = LocalStore::new_local(config(), StoreLimits::default()).unwrap();
    for invalid in [
        SettingsLimits {
            key_bytes: 0,
            ..SettingsLimits::default()
        },
        SettingsLimits {
            key_bytes: 101,
            ..SettingsLimits::default()
        },
        SettingsLimits {
            value_bytes: 0,
            ..SettingsLimits::default()
        },
        SettingsLimits {
            query_rows: 0,
            ..SettingsLimits::default()
        },
        SettingsLimits {
            input_bytes: 0,
            ..SettingsLimits::default()
        },
        SettingsLimits {
            output_bytes: 0,
            ..SettingsLimits::default()
        },
    ] {
        assert!(matches!(
            s.settings(invalid),
            Err(SettingsError::InvalidLimits)
        ));
    }
    let repo = s.settings(SettingsLimits::default()).unwrap();
    assert!(repo.get_many(&[]).await.unwrap().is_empty());
    repo.set_many(&[]).await.unwrap();
    assert_eq!(s.snapshot().connections, 0);
}
