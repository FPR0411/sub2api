//! Opt-in PostgreSQL16 tests. Only the fixed disposable full-schema database is
//! reachable, and only uniquely named synthetic rows are inserted/deleted.
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sub2api_store::{
    LocalStore, StoreError, StoreLimits,
    identity::{IdentityError, MAX_ALLOWED_GROUPS, MAX_IDENTITY_FIELD_BYTES},
};
use tokio::task::JoinHandle;
use tokio_postgres::{Client, Config, NoTls};

const DATABASE: &str = "sub2api_rust_identity_test";
const PASSWORD: &str = "synthetic-password-hash-never-log";
const TOTP: &str = "synthetic-encrypted-totp-never-log";
fn config(reader: bool) -> Config {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(55432)
        .user("postgres")
        .dbname(DATABASE)
        .application_name(if reader {
            "sub2api-rust-identity-reader"
        } else {
            "sub2api-rust-identity-fixture"
        })
        .options("-c timezone=UTC");
    c
}
struct Fixture {
    db: Client,
    observer: Client,
    drivers: Vec<JoinHandle<()>>,
    prefix: String,
    users: Vec<i64>,
    groups: Vec<i64>,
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
        let mut clients = Vec::new();
        let mut drivers = Vec::new();
        for _ in 0..2 {
            let (db, connection) = config(false)
                .connect(NoTls)
                .await
                .expect("fixed disposable PostgreSQL16 database must be running");
            drivers.push(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let row = db.query_one("SELECT current_database(), current_user, host(inet_server_addr()), inet_server_port(), current_setting('server_version_num')::int, (SELECT count(*) FROM public.schema_migrations)", &[]).await.unwrap();
            assert_eq!(row.get::<_, String>(0), DATABASE);
            assert_eq!(row.get::<_, String>(1), "postgres");
            assert_eq!(row.get::<_, String>(2), "127.0.0.1");
            assert_eq!(row.get::<_, i32>(3), 55432);
            assert!((160000..170000).contains(&row.get::<_, i32>(4)));
            assert_eq!(
                row.get::<_, i64>(5),
                306,
                "unchanged full upstream schema required"
            );
            clients.push(db);
        }
        let observer = clients.pop().unwrap();
        let db = clients.pop().unwrap();
        Self {
            db,
            observer,
            drivers,
            prefix: format!(
                "rust-identity-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ),
            users: Vec::new(),
            groups: Vec::new(),
        }
    }
    fn store(&self, limits: StoreLimits) -> LocalStore {
        LocalStore::new_local(config(true), limits).unwrap()
    }
    async fn user(&mut self, suffix: &str) -> (i64, String) {
        let email = format!("{}-{suffix}@example.invalid", self.prefix);
        let id = self.db.query_one("INSERT INTO public.users(email,password_hash,username) VALUES($1,$2,$3) RETURNING id", &[&email, &PASSWORD, &self.prefix]).await.unwrap().get(0);
        self.users.push(id);
        (id, email)
    }
    async fn group(&mut self) -> i64 {
        let name = format!("{}-g{}", self.prefix, self.groups.len());
        let id = self
            .db
            .query_one(
                "INSERT INTO public.groups(name) VALUES($1) RETURNING id",
                &[&name],
            )
            .await
            .unwrap()
            .get(0);
        self.groups.push(id);
        id
    }
    async fn allow(&self, user: i64, group: i64) {
        self.db
            .execute(
                "INSERT INTO public.user_allowed_groups(user_id,group_id) VALUES($1,$2)",
                &[&user, &group],
            )
            .await
            .unwrap();
    }
    async fn cleanup(&self) {
        // Only IDs returned by this fixture's INSERTs, never a schema/database drop.
        self.db.batch_execute("ROLLBACK").await.unwrap();
        self.db
            .execute(
                "DELETE FROM public.user_allowed_groups WHERE user_id=ANY($1)",
                &[&self.users],
            )
            .await
            .unwrap();
        self.db
            .execute("DELETE FROM public.users WHERE id=ANY($1)", &[&self.users])
            .await
            .unwrap();
        self.db
            .execute(
                "DELETE FROM public.groups WHERE id=ANY($1)",
                &[&self.groups],
            )
            .await
            .unwrap();
    }
    async fn wait_for_blocked_reader(&self, query_fragment: &str) {
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let n: i64 = self.observer.query_one("SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname=current_database() AND application_name='sub2api-rust-identity-reader' AND wait_event_type='Lock' AND strpos(query,$1)>0", &[&query_fragment]).await.unwrap().get(0);
                if n > 0 { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("reader must actually reach the blocked database query");
    }
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn persistent_auth_profile_fields_and_exact_balances_are_preserved() {
    let mut f = Fixture::new().await;
    let (id, _) = f.user("fields").await;
    let original_email = format!("  {}-Fields@Example.Invalid  ", f.prefix);
    let extra = "[{\"email\":\"notify@example.invalid\",\"verified\":true}]";
    f.db.execute("UPDATE public.users SET email=$2,role='admin',status='disabled',balance=999999999999.12345678,frozen_balance=-0.00000001,concurrency=17,username='synthetic display',notes='synthetic notes',totp_secret_encrypted=$3,totp_enabled=true,totp_enabled_at=to_timestamp(1700000000.123456),signup_source='oidc',last_login_at=to_timestamp(1700000001.123456),last_active_at=to_timestamp(1700000002.123456),created_at=to_timestamp(1700000003.123456),updated_at=to_timestamp(1700000004.123456),restrict_public_groups=true,balance_notify_enabled=false,balance_notify_threshold_type='percentage',balance_notify_threshold=12.12345678,balance_notify_extra_emails=$4,total_recharged=999999999999.99999999,rpm_limit=73 WHERE id=$1", &[&id, &original_email, &TOTP, &extra]).await.unwrap();
    let first = f.group().await;
    let second = f.group().await;
    f.db.execute(
        "UPDATE public.groups SET deleted_at=NOW(),status='disabled' WHERE id=$1",
        &[&first],
    )
    .await
    .unwrap();
    f.allow(id, second).await;
    f.allow(id, first).await;
    let s = f.store(StoreLimits::default());
    let by_id = s.identity_by_id(id).await;
    let by_email = s
        .identity_by_email(&format!(
            "\u{0085}\u{2003}{}-FIELDS@EXAMPLE.INVALID\u{3000}",
            f.prefix
        ))
        .await;
    f.cleanup().await;
    let user = by_id.expect("a persisted disabled user must be returned, not Missing");
    assert_eq!(by_email.unwrap(), user);
    assert_eq!(user.id, id);
    assert_eq!(user.email, original_email);
    assert!(
        user.password_hash.expose_secret() == PASSWORD,
        "raw password hash must be preserved without logging it"
    );
    assert!(
        user.totp_secret_encrypted.as_ref().unwrap().expose_secret() == TOTP,
        "encrypted TOTP must be preserved without logging it"
    );
    assert_eq!(user.role, "admin");
    assert_eq!(user.status, "disabled");
    assert_eq!(user.balance, "999999999999.12345678");
    assert_eq!(user.frozen_balance, "-0.00000001");
    assert_eq!(user.concurrency, 17);
    assert_eq!(user.username, "synthetic display");
    assert_eq!(user.notes, "synthetic notes");
    assert!(user.totp_enabled);
    let stamp = |sec| UNIX_EPOCH + Duration::from_secs(sec) + Duration::from_micros(123456);
    assert_eq!(user.totp_enabled_at, Some(stamp(1700000000)));
    assert_eq!(user.signup_source, "oidc");
    assert_eq!(user.last_login_at, Some(stamp(1700000001)));
    assert_eq!(user.last_active_at, Some(stamp(1700000002)));
    assert_eq!(user.created_at, stamp(1700000003));
    assert_eq!(user.updated_at, stamp(1700000004));
    assert_eq!(user.deleted_at, None);
    assert!(user.restrict_public_groups);
    assert!(!user.balance_notify_enabled);
    assert_eq!(user.balance_notify_threshold_type, "percentage");
    assert_eq!(
        user.balance_notify_threshold.as_deref(),
        Some("12.12345678")
    );
    assert_eq!(user.balance_notify_extra_emails, extra);
    assert_eq!(user.total_recharged, "999999999999.99999999");
    assert_eq!(user.rpm_limit, 73);
    assert_eq!(
        user.allowed_groups,
        vec![first, second],
        "Go loads the relationship directly, including deleted/disabled groups"
    );
    for debug in [
        format!("{user:?}"),
        format!("{:?}", user.password_hash),
        format!("{:?}", user.totp_secret_encrypted),
    ] {
        assert!(
            !debug.contains(PASSWORD)
                && !debug.contains(TOTP)
                && !debug.contains(&original_email)
                && !debug.contains("synthetic notes"),
            "Debug must not disclose identity data"
        );
    }
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn missing_softdeleted_and_nullable_defaults_are_distinct_from_disabled() {
    let mut f = Fixture::new().await;
    let (id, email) = f.user("missing").await;
    let s = f.store(StoreLimits::default());
    let defaults = s.identity_by_id(id).await;
    f.db.execute(
        "UPDATE public.users SET deleted_at=NOW() WHERE id=$1",
        &[&id],
    )
    .await
    .unwrap();
    let deleted_id = s.identity_by_id(id).await;
    let deleted_email = s.identity_by_email(&email).await;
    let missing_id = s.identity_by_id(-1).await;
    let missing_email = s
        .identity_by_email(&format!("{}-absent@example.invalid", f.prefix))
        .await;
    f.cleanup().await;
    let defaults = defaults.expect("default persisted user must be found");
    assert_eq!(defaults.balance, "0.00000000");
    assert_eq!(defaults.frozen_balance, "0.00000000");
    assert_eq!(defaults.total_recharged, "0.00000000");
    assert_eq!(defaults.balance_notify_threshold, None);
    assert_eq!(defaults.totp_secret_encrypted, None);
    assert_eq!(defaults.totp_enabled_at, None);
    assert_eq!(defaults.last_login_at, None);
    assert_eq!(defaults.last_active_at, None);
    assert!(!defaults.totp_enabled);
    assert!(!defaults.restrict_public_groups);
    assert!(defaults.allowed_groups.is_empty());
    for result in [deleted_id, deleted_email, missing_id, missing_email] {
        assert!(
            matches!(result, Err(IdentityError::Missing)),
            "missing and deleted identities must not be returned"
        );
    }
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn normalized_duplicate_email_is_ambiguous_without_pii_and_deleted_duplicate_is_ignored() {
    let mut f = Fixture::new().await;
    let (first, email) = f.user("duplicate").await;
    let (second, _) = f.user("other").await;
    let variant = format!(" {} ", email.to_uppercase());
    f.db.execute(
        "UPDATE public.users SET email=$2 WHERE id=$1",
        &[&second, &variant],
    )
    .await
    .unwrap();
    let s = f.store(StoreLimits::default());
    let ambiguous = s.identity_by_email(&email).await;
    f.db.execute(
        "UPDATE public.users SET deleted_at=NOW() WHERE id=$1",
        &[&second],
    )
    .await
    .unwrap();
    let unique = s.identity_by_email(&email).await;
    f.cleanup().await;
    assert!(
        matches!(ambiguous, Err(IdentityError::Ambiguous)),
        "never pick the first normalized duplicate"
    );
    let error = ambiguous.unwrap_err();
    assert!(
        !format!("{error:?} {error}").contains(&f.prefix),
        "ambiguous lookup errors must not disclose the lookup input"
    );
    assert_eq!(unique.unwrap().id, first);
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn go_trimspace_simple_unicode_lowercase_and_empty_normalized_fallback_are_faithful() {
    let mut f = Fixture::new().await;
    let (id, _) = f.user("unicode").await;
    let email = format!("i-\u{03bf}\u{03c3}-{}@example.invalid", f.prefix);
    f.db.execute(
        "UPDATE public.users SET email=$2 WHERE id=$1",
        &[&id, &email],
    )
    .await
    .unwrap();
    let (blank_id, _) = f.user("blank").await;
    f.db.execute(
        "UPDATE public.users SET email=E'\\t' WHERE id=$1",
        &[&blank_id],
    )
    .await
    .unwrap();
    let s = f.store(StoreLimits::default());
    let input = format!(
        "\t\n\r\u{0085}\u{00a0}\u{1680}\u{2000}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{0130}-\u{039f}\u{03a3}-{}@EXAMPLE.INVALID\u{3000}",
        f.prefix.to_uppercase()
    );
    let unicode = s.identity_by_email(&input).await;
    let blank = s.identity_by_email("\t").await;
    let not_blank = s.identity_by_email(" \t ").await;
    let zero_width = s
        .identity_by_email(&format!("\u{200b}{email}\u{200b}"))
        .await;
    f.cleanup().await;
    assert_eq!(
        unicode.unwrap().id,
        id,
        "Go lowercase is simple per-rune, not Rust full/contextual lowercase"
    );
    assert_eq!(blank.unwrap().id, blank_id);
    assert!(
        matches!(not_blank, Err(IdentityError::Missing)),
        "Go uses exact original input when normalized input is empty"
    );
    assert!(
        matches!(zero_width, Err(IdentityError::Missing)),
        "zero-width space is not Go TrimSpace whitespace"
    );
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn oversized_fields_fail_closed_instead_of_returning_truncated_identity() {
    let mut f = Fixture::new().await;
    let (id, _) = f.user("bounds").await;
    let s = f.store(StoreLimits::default());
    let exact = "x".repeat(MAX_IDENTITY_FIELD_BYTES);
    f.db.execute(
        "UPDATE public.users SET notes=$2 WHERE id=$1",
        &[&id, &exact],
    )
    .await
    .unwrap();
    let boundary = s.identity_by_id(id).await;
    let mut failures = Vec::new();
    for field in [
        "notes",
        "totp_secret_encrypted",
        "balance_notify_extra_emails",
    ] {
        let oversized = "\u{5bc6}".repeat(MAX_IDENTITY_FIELD_BYTES / 3 + 1);
        f.db.execute("UPDATE public.users SET notes='',totp_secret_encrypted=NULL,balance_notify_extra_emails='[]' WHERE id=$1", &[&id]).await.unwrap();
        f.db.execute(
            &format!("UPDATE public.users SET {field}=$2 WHERE id=$1"),
            &[&id, &oversized],
        )
        .await
        .unwrap();
        failures.push(s.identity_by_id(id).await);
    }
    let input_limit = s
        .identity_by_email(&"x".repeat(MAX_IDENTITY_FIELD_BYTES + 1))
        .await;
    f.cleanup().await;
    assert_eq!(boundary.unwrap().notes.len(), MAX_IDENTITY_FIELD_BYTES);
    for result in failures {
        assert!(
            matches!(result, Err(IdentityError::DataLimit)),
            "oversized UTF-8 field must fail closed, never truncate"
        );
    }
    assert!(matches!(input_limit, Err(IdentityError::InvalidInput)));
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn allowed_group_cardinality_is_bounded_without_hidden_truncation() {
    let mut f = Fixture::new().await;
    let (id, _) = f.user("manygroups").await;
    let count = i32::try_from(MAX_ALLOWED_GROUPS + 1).unwrap();
    let rows = f.db.query("INSERT INTO public.groups(name) SELECT $1::text || '-many-' || i::text FROM generate_series(1,$2::int) AS i RETURNING id", &[&f.prefix, &count]).await.unwrap();
    f.groups.extend(rows.iter().map(|r| r.get::<_, i64>(0)));
    let group_ids = f.groups[..MAX_ALLOWED_GROUPS].to_vec();
    f.db.execute(
        "INSERT INTO public.user_allowed_groups(user_id,group_id) SELECT $1,unnest($2::bigint[])",
        &[&id, &group_ids],
    )
    .await
    .unwrap();
    let s = f.store(StoreLimits::default());
    let boundary = s.identity_by_id(id).await;
    f.allow(id, f.groups[MAX_ALLOWED_GROUPS]).await;
    let overflow = s.identity_by_id(id).await;
    f.cleanup().await;
    assert_eq!(boundary.unwrap().allowed_groups, group_ids);
    assert!(
        matches!(overflow, Err(IdentityError::DataLimit)),
        "a limit must not silently omit allowed groups"
    );
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn profile_and_allowed_groups_share_one_consistent_snapshot() {
    let mut f = Fixture::new().await;
    let (id, _) = f.user("snapshot").await;
    let first = f.group().await;
    let second = f.group().await;
    f.allow(id, first).await;
    f.db.batch_execute("BEGIN; LOCK TABLE public.user_allowed_groups IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let s = f.store(StoreLimits::default());
    let task = tokio::spawn(async move { s.identity_by_id(id).await });
    f.wait_for_blocked_reader("user_allowed_groups").await;
    f.db.execute(
        "UPDATE public.users SET username='new-snapshot' WHERE id=$1",
        &[&id],
    )
    .await
    .unwrap();
    f.allow(id, second).await;
    f.db.batch_execute("COMMIT").await.unwrap();
    let result = task.await.unwrap();
    f.cleanup().await;
    let user = result.unwrap();
    assert_eq!(user.username, f.prefix);
    assert_eq!(
        user.allowed_groups,
        vec![first],
        "profile and relationship must not mix pre/post commit data"
    );
}

#[tokio::test]
#[ignore = "requires SUB2API_LOCAL_DB_TESTS=1 and fixed local PostgreSQL16 clone"]
async fn cancellation_admission_and_timeouts_discard_connections_and_recover() {
    let mut f = Fixture::new().await;
    let (id, _) = f.user("cancel").await;
    let limits = StoreLimits {
        connections: 1,
        admitted: 1,
        operation_timeout: Duration::from_secs(3),
        statement_timeout: Duration::from_secs(2),
        ..StoreLimits::default()
    };
    let s = f.store(limits);
    f.db.batch_execute("BEGIN; LOCK TABLE public.users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let pending = s.clone();
    let task = tokio::spawn(async move { pending.identity_by_id(id).await });
    f.wait_for_blocked_reader("users").await;
    assert!(matches!(
        s.identity_by_id(id).await,
        Err(IdentityError::Store(StoreError::Busy))
    ));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(s.snapshot().admitted, 0);
    assert_eq!(
        s.snapshot().connections,
        0,
        "cancelled transaction connection must not re-enter the pool"
    );
    f.db.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(s.identity_by_id(id).await.unwrap().id, id);
    for (operation, statement, expect_statement) in [(100, 1000, false), (1000, 100, true)] {
        let s = f.store(StoreLimits {
            connections: 1,
            admitted: 1,
            operation_timeout: Duration::from_millis(operation),
            statement_timeout: Duration::from_millis(statement),
            ..StoreLimits::default()
        });
        f.db.batch_execute("BEGIN; LOCK TABLE public.users IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        let result = s.identity_by_id(id).await;
        if expect_statement {
            assert!(
                matches!(&result, Err(IdentityError::Store(StoreError::Database(code))) if code == "57014"),
                "statement_timeout must be SET LOCAL and sanitized"
            );
        } else {
            assert!(matches!(result, Err(IdentityError::Timeout)));
        }
        assert_eq!(s.snapshot().admitted, 0);
        assert_eq!(s.snapshot().connections, 0);
        f.db.batch_execute("ROLLBACK").await.unwrap();
        assert_eq!(s.identity_by_id(id).await.unwrap().id, id);
    }
    f.cleanup().await;
}
