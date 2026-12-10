//! Fixed, opt-in local PostgreSQL16 profile extras tests; synthetic fixtures only.
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sub2api_store::{
    LocalStore, StoreError, StoreLimits,
    profile::{
        MAX_PROFILE_FIELD_BYTES, MAX_PROFILE_IDENTITIES, MAX_PROFILE_METADATA_BYTES,
        MAX_PROFILE_TOTAL_BYTES, ProfileError,
    },
};
use tokio::task::JoinHandle;
use tokio_postgres::{Client, Config, NoTls};

const DATABASE: &str = "sub2api_rust_profile_test";
fn config(reader: bool) -> Config {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(55432)
        .user("postgres")
        .dbname(DATABASE)
        .application_name(if reader {
            "sub2api-rust-profile-reader"
        } else {
            "sub2api-rust-profile-fixture"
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
            let (db, conn) = config(false)
                .connect(NoTls)
                .await
                .expect("fixed disposable profile database must be running");
            drivers.push(tokio::spawn(async move {
                let _ = conn.await;
            }));
            let row = db.query_one("SELECT current_database(),current_user,host(inet_server_addr()),inet_server_port(),current_setting('server_version_num')::int,(SELECT count(*) FROM public.schema_migrations)", &[]).await.unwrap();
            assert_eq!(row.get::<_, String>(0), DATABASE);
            assert_eq!(row.get::<_, String>(1), "postgres");
            assert_eq!(row.get::<_, String>(2), "127.0.0.1");
            assert_eq!(row.get::<_, i32>(3), 55432);
            assert!((160000..170000).contains(&row.get::<_, i32>(4)));
            assert_eq!(row.get::<_, i64>(5), 306);
            clients.push(db);
        }
        Self {
            observer: clients.pop().unwrap(),
            db: clients.pop().unwrap(),
            drivers,
            prefix: format!(
                "rust-profile-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ),
            users: Vec::new(),
        }
    }
    fn store(&self, limits: StoreLimits) -> LocalStore {
        LocalStore::new_local(config(true), limits).unwrap()
    }
    async fn user(&mut self) -> i64 {
        let email = format!("{}-{}@example.invalid", self.prefix, self.users.len());
        let id = self.db.query_one("INSERT INTO public.users(email,password_hash,username) VALUES($1,'synthetic-not-a-real-hash',$2) RETURNING id", &[&email, &self.prefix]).await.unwrap().get(0);
        self.users.push(id);
        id
    }
    async fn avatar(&self, user: i64) {
        self.db.execute("INSERT INTO public.user_avatars(user_id,storage_provider,storage_key,url,content_type,byte_size,sha256) VALUES($1,'database',$2,'https://synthetic.invalid/avatar','image/png',12345,'synthetic-sha256')", &[&user, &self.prefix]).await.unwrap();
    }
    async fn identity(&self, user: i64, suffix: &str) -> i64 {
        let key = format!("{}-{suffix}", self.prefix);
        self.db.query_one("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject) VALUES($1,'oidc',$2,$2) RETURNING id", &[&user, &key]).await.unwrap().get(0)
    }
    async fn cleanup(&self) {
        self.db.batch_execute("ROLLBACK").await.unwrap();
        self.db
            .execute(
                "DELETE FROM public.auth_identities WHERE user_id=ANY($1)",
                &[&self.users],
            )
            .await
            .unwrap();
        self.db
            .execute(
                "DELETE FROM public.user_avatars WHERE user_id=ANY($1)",
                &[&self.users],
            )
            .await
            .unwrap();
        self.db
            .execute("DELETE FROM public.users WHERE id=ANY($1)", &[&self.users])
            .await
            .unwrap();
    }
    async fn wait_for_blocked_reader(&self, fragment: &str) -> bool {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let count: i64 = self.observer.query_one("SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname=current_database() AND application_name='sub2api-rust-profile-reader' AND wait_event_type='Lock' AND strpos(query,$1)>0", &[&fragment]).await.unwrap().get(0);
                if count > 0 { return; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.is_ok()
    }
}

#[tokio::test]
#[ignore = "requires explicit opt-in and fixed profile PostgreSQL16 clone"]
async fn source_avatar_and_identity_fields_preserve_nulls_json_timestamps_and_go_trim() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let other = f.user().await;
    f.avatar(user).await;
    let first = f.identity(user, "first").await;
    let _second = f.identity(user, "second").await;
    f.identity(other, "unrelated").await;
    let key = format!("\u{0085}\u{2003}{}-First\u{3000}", f.prefix);
    let subject = "\t\u{00a0}synthetic-subject\u{202f}";
    let issuer = "  https://synthetic.invalid/issuer  ";
    let metadata = "{\"display_name\":\"synthetic-name\",\"avatar_url\":\"https://synthetic.invalid/provider-avatar\",\"nested\":{\"pii\":\"synthetic-sensitive\"}}";
    f.db.execute("UPDATE public.auth_identities SET provider_key=$2,provider_subject=$3,issuer=$4,verified_at=to_timestamp(1700000000.123456),metadata=$5::text::jsonb,created_at=to_timestamp(1700000001.123456),updated_at=to_timestamp(1700000002.123456) WHERE id=$1", &[&first,&key,&subject,&issuer,&metadata]).await.unwrap();
    let canonical: String =
        f.db.query_one(
            "SELECT metadata::text FROM public.auth_identities WHERE id=$1",
            &[&first],
        )
        .await
        .unwrap()
        .get(0);
    let s = f.store(StoreLimits::default());
    let result = s.profile_extras_by_id(user).await;
    f.cleanup().await;
    let extras = result.unwrap();
    let avatar = extras
        .avatar
        .as_ref()
        .expect("stored avatar must not be omitted");
    assert_eq!(avatar.storage_provider, "database");
    assert_eq!(avatar.storage_key, f.prefix);
    assert_eq!(avatar.url, "https://synthetic.invalid/avatar");
    assert_eq!(avatar.content_type, "image/png");
    assert_eq!(avatar.byte_size, 12345);
    assert_eq!(avatar.sha256, "synthetic-sha256");
    assert_eq!(
        extras.identities.len(),
        2,
        "only this user's identities, not unrelated user rows"
    );
    let identity = &extras.identities[0];
    assert_eq!(identity.provider_type, "oidc");
    assert_eq!(identity.provider_key, format!("{}-First", f.prefix));
    assert_eq!(identity.provider_subject, "synthetic-subject");
    assert_eq!(
        identity.issuer.as_deref(),
        Some(issuer),
        "issuer is NOT trimmed by Go"
    );
    assert_eq!(identity.metadata_json, canonical);
    let stamp = |sec| UNIX_EPOCH + Duration::from_secs(sec) + Duration::from_micros(123456);
    assert_eq!(identity.verified_at, Some(stamp(1700000000)));
    assert_eq!(identity.created_at, stamp(1700000001));
    assert_eq!(identity.updated_at, stamp(1700000002));
    assert_eq!(extras.identities[1].issuer, None);
    assert_eq!(extras.identities[1].verified_at, None);
    assert_eq!(extras.identities[1].metadata_json, "{}");
    for debug in [
        format!("{extras:?}"),
        format!("{avatar:?}"),
        format!("{identity:?}"),
    ] {
        for secret in [
            &f.prefix,
            "synthetic-subject",
            "synthetic-sensitive",
            "synthetic.invalid",
            "synthetic-name",
            "synthetic-sha256",
        ] {
            assert!(
                !debug.contains(secret),
                "all profile raw Debug must redact stored content"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires explicit opt-in and fixed profile PostgreSQL16 clone"]
async fn absent_avatar_and_identity_rows_are_valid_without_inventing_user_existence_policy() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let s = f.store(StoreLimits::default());
    let absent = s.profile_extras_by_id(user).await.unwrap();
    let nonexistent = s.profile_extras_by_id(-1).await.unwrap();
    f.identity(user, "retained").await;
    f.db.execute(
        "UPDATE public.users SET deleted_at=NOW(),status='disabled' WHERE id=$1",
        &[&user],
    )
    .await
    .unwrap();
    let deleted_user = s.profile_extras_by_id(user).await;
    f.cleanup().await;
    assert!(absent.avatar.is_none() && absent.identities.is_empty());
    assert!(nonexistent.avatar.is_none() && nonexistent.identities.is_empty());
    assert_eq!(
        deleted_user.unwrap().identities.len(),
        1,
        "extras repository does not add a users/status/soft-delete join absent from source"
    );
}

#[tokio::test]
#[ignore = "requires explicit opt-in and fixed profile PostgreSQL16 clone"]
async fn text_and_metadata_size_bounds_accept_exact_limits_and_refuse_oversize_without_truncation()
{
    let mut f = Fixture::new().await;
    let user = f.user().await;
    f.avatar(user).await;
    let identity = f.identity(user, "bounds").await;
    let s = f.store(StoreLimits::default());
    let exact = "x".repeat(MAX_PROFILE_FIELD_BYTES);
    f.db.execute(
        "UPDATE public.user_avatars SET storage_key=$2 WHERE user_id=$1",
        &[&user, &exact],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.auth_identities SET provider_key=$2 WHERE id=$1",
        &[&identity, &exact],
    )
    .await
    .unwrap();
    let overhead: i32 =
        f.db.query_one(
            "SELECT octet_length(jsonb_build_object('data','')::text)",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let payload = i32::try_from(MAX_PROFILE_METADATA_BYTES).unwrap() - overhead;
    f.db.execute("UPDATE public.auth_identities SET metadata=jsonb_build_object('data',repeat('x',$2::int)) WHERE id=$1", &[&identity,&payload]).await.unwrap();
    let boundary = s.profile_extras_by_id(user).await;
    let mut rejected = Vec::new();
    for column in ["storage_key", "url"] {
        let oversized = "\u{5bc6}".repeat(MAX_PROFILE_FIELD_BYTES / 3 + 1);
        f.db.execute(
            &format!("UPDATE public.user_avatars SET {column}=$2 WHERE user_id=$1"),
            &[&user, &oversized],
        )
        .await
        .unwrap();
        rejected.push(s.profile_extras_by_id(user).await);
        f.db.execute(
            &format!("UPDATE public.user_avatars SET {column}='' WHERE user_id=$1"),
            &[&user],
        )
        .await
        .unwrap();
    }
    for column in ["provider_key", "provider_subject", "issuer"] {
        let oversized = "\u{5bc6}".repeat(MAX_PROFILE_FIELD_BYTES / 3 + 1);
        f.db.execute(
            &format!("UPDATE public.auth_identities SET {column}=$2 WHERE id=$1"),
            &[&identity, &oversized],
        )
        .await
        .unwrap();
        rejected.push(s.profile_extras_by_id(user).await);
        f.db.execute(
            &format!("UPDATE public.auth_identities SET {column}=$2 WHERE id=$1"),
            &[&identity, &f.prefix],
        )
        .await
        .unwrap();
    }
    f.db.execute("UPDATE public.auth_identities SET metadata=jsonb_build_object('data',repeat('x',$2::int)) WHERE id=$1", &[&identity,&(payload+1)]).await.unwrap();
    rejected.push(s.profile_extras_by_id(user).await);
    f.cleanup().await;
    let boundary = boundary.unwrap();
    assert_eq!(
        boundary.avatar.unwrap().storage_key.len(),
        MAX_PROFILE_FIELD_BYTES
    );
    assert_eq!(
        boundary.identities[0].provider_key.len(),
        MAX_PROFILE_FIELD_BYTES
    );
    assert_eq!(
        boundary.identities[0].metadata_json.len(),
        MAX_PROFILE_METADATA_BYTES
    );
    for result in rejected {
        assert!(
            matches!(result, Err(ProfileError::DataLimit)),
            "oversized field must fail closed, not truncate or return partial profile"
        );
    }
}

#[tokio::test]
#[ignore = "requires explicit opt-in and fixed profile PostgreSQL16 clone"]
async fn identity_cardinality_and_total_payload_are_bounded_without_partial_results() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    let s = f.store(StoreLimits::default());
    let count = i32::try_from(MAX_PROFILE_IDENTITIES).unwrap();
    f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject) SELECT $1,'oidc',$2::text||'-'||i::text,$2::text||'-'||i::text FROM generate_series(1,$3::int) i", &[&user,&f.prefix,&count]).await.unwrap();
    let boundary = s.profile_extras_by_id(user).await;
    f.identity(user, "overflow").await;
    let count_error = s.profile_extras_by_id(user).await;
    f.db.execute(
        "DELETE FROM public.auth_identities WHERE user_id=$1",
        &[&user],
    )
    .await
    .unwrap();
    let number = i32::try_from(MAX_PROFILE_TOTAL_BYTES / MAX_PROFILE_METADATA_BYTES + 1).unwrap();
    f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata) SELECT $1,'oidc',$2::text||'-total-'||i::text,$2::text||'-total-'||i::text,jsonb_build_object('data',repeat('x',65500)) FROM generate_series(1,$3::int) i", &[&user,&f.prefix,&number]).await.unwrap();
    let total_error = s.profile_extras_by_id(user).await;
    f.cleanup().await;
    assert_eq!(boundary.unwrap().identities.len(), MAX_PROFILE_IDENTITIES);
    assert!(
        matches!(count_error, Err(ProfileError::DataLimit)),
        "N+1 identities must fail closed"
    );
    assert!(
        matches!(total_error, Err(ProfileError::DataLimit)),
        "many individually valid fields must not bypass total bytes cap"
    );
}

#[tokio::test]
#[ignore = "requires explicit opt-in and fixed profile PostgreSQL16 clone"]
async fn avatar_and_identity_rows_share_one_read_only_consistent_snapshot() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    f.avatar(user).await;
    f.identity(user, "old").await;
    f.db.batch_execute("BEGIN; LOCK TABLE public.auth_identities IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let s = f.store(StoreLimits::default());
    let task = tokio::spawn(async move { s.profile_extras_by_id(user).await });
    let blocked = f.wait_for_blocked_reader("auth_identities").await;
    f.db.execute(
        "UPDATE public.user_avatars SET url='https://synthetic.invalid/new' WHERE user_id=$1",
        &[&user],
    )
    .await
    .unwrap();
    f.identity(user, "new").await;
    f.db.batch_execute("COMMIT").await.unwrap();
    let result = task.await.unwrap();
    f.cleanup().await;
    assert!(
        blocked,
        "reader must reach an actual blocked database query"
    );
    let extras = result.unwrap();
    assert_eq!(
        extras.avatar.unwrap().url,
        "https://synthetic.invalid/avatar"
    );
    assert_eq!(
        extras.identities.len(),
        1,
        "avatar and identities cannot mix old/new commits"
    );
}

#[tokio::test]
#[ignore = "requires explicit opt-in and fixed profile PostgreSQL16 clone"]
async fn cancellation_admission_and_both_deadlines_discard_connections_and_recover() {
    let mut f = Fixture::new().await;
    let user = f.user().await;
    f.avatar(user).await;
    let s = f.store(StoreLimits {
        connections: 1,
        admitted: 1,
        operation_timeout: Duration::from_secs(5),
        statement_timeout: Duration::from_secs(4),
        ..StoreLimits::default()
    });
    f.db.batch_execute("BEGIN; LOCK TABLE public.user_avatars IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let clone = s.clone();
    let task = tokio::spawn(async move { clone.profile_extras_by_id(user).await });
    let blocked = f.wait_for_blocked_reader("user_avatars").await;
    let saturated = s.profile_extras_by_id(user).await;
    task.abort();
    let cancelled = task.await;
    let snapshot = s.snapshot();
    f.db.batch_execute("ROLLBACK").await.unwrap();
    let recovered = s.profile_extras_by_id(user).await;
    let mut deadlines = Vec::new();
    for (operation, statement) in [(100, 1000), (1000, 100)] {
        let store = f.store(StoreLimits {
            connections: 1,
            admitted: 1,
            operation_timeout: Duration::from_millis(operation),
            statement_timeout: Duration::from_millis(statement),
            ..StoreLimits::default()
        });
        f.db.batch_execute("BEGIN; LOCK TABLE public.user_avatars IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        let error = store.profile_extras_by_id(user).await;
        let state = store.snapshot();
        f.db.batch_execute("ROLLBACK").await.unwrap();
        let recovery = store.profile_extras_by_id(user).await;
        deadlines.push((operation, error, state, recovery));
    }
    f.cleanup().await;
    assert!(blocked, "cancel test must observe actual blocked DB call");
    assert!(matches!(
        saturated,
        Err(ProfileError::Store(StoreError::Busy))
    ));
    assert!(cancelled.unwrap_err().is_cancelled());
    assert_eq!(snapshot.admitted, 0);
    assert_eq!(snapshot.connections, 0);
    assert!(recovered.unwrap().avatar.is_some());
    for (operation, error, state, recovery) in deadlines {
        if operation == 100 {
            assert!(matches!(error, Err(ProfileError::Timeout)));
        } else {
            assert!(
                matches!(error,Err(ProfileError::Store(StoreError::Database(code))) if code=="57014")
            );
        }
        assert_eq!(state.admitted, 0);
        assert_eq!(state.connections, 0);
        assert!(recovery.unwrap().avatar.is_some());
    }
}
