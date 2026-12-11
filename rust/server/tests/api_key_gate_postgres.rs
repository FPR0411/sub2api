//! Opt-in real-PostgreSQL proof of the `/v1/chat/completions` API-key gate.
//! The upstream remains the explicit loopback mock; this only proves auth policy.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use std::time::{SystemTime, UNIX_EPOCH};
use sub2api_server::{application, config::RuntimeConfig};
use tokio::task::JoinHandle;
use tokio_postgres::{Client, Config, NoTls};
use tower::ServiceExt;

const DATABASE: &str = "sub2api_rust_panel_test";
const SECRET: &str = "synthetic-panel-test-secret-not-for-production-use";
fn pg() -> Config {
    let mut c = Config::new();
    c.host("127.0.0.1")
        .port(55432)
        .user("postgres")
        .dbname(DATABASE)
        .options("-c timezone=UTC");
    c
}
struct Fixture {
    db: Client,
    driver: JoinHandle<()>,
    prefix: String,
    keys: Vec<i64>,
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
            "explicit local database test opt-in required"
        );
        let (db, conn) = pg()
            .connect(NoTls)
            .await
            .expect("fixed disposable panel database must be running");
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
            driver,
            prefix: format!(
                "rust-gate-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ),
            keys: Vec::new(),
        }
    }
    async fn user(&self, status: &str, balance: &str) -> i64 {
        self.db
            .query_one(
                "INSERT INTO public.users(email,password_hash,username,status,role,balance,frozen_balance,total_recharged,concurrency) VALUES($1,'synthetic-not-a-real-hash',$2,$3,'user',$4::text::numeric,0,0,5) RETURNING id",
                &[&format!("{}-{status}@example.invalid", self.prefix), &self.prefix, &status, &balance],
            )
            .await
            .unwrap()
            .get(0)
    }
    async fn key(
        &mut self,
        user: i64,
        credential: &str,
        status: &str,
        quota: Option<&str>,
        quota_used: &str,
    ) -> i64 {
        let id: i64 = self
            .db
            .query_one(
                "INSERT INTO public.api_keys(user_id,key,name,status,quota,quota_used,usage_5h,usage_1d,usage_7d) VALUES($1,$2,$3,$4,COALESCE($5::text::numeric,0),$6::text::numeric,0,0,0) RETURNING id",
                &[&user, &credential, &format!("{}-{status}", self.prefix), &status, &quota, &quota_used],
            )
            .await
            .unwrap()
            .get(0);
        self.keys.push(id);
        id
    }
    async fn cleanup(&mut self) {
        for id in self.keys.drain(..) {
            let _ = self
                .db
                .execute("DELETE FROM public.api_keys WHERE id=$1", &[&id])
                .await;
        }
        let pattern = format!("{}-%", self.prefix);
        let _ = self
            .db
            .execute("DELETE FROM public.users WHERE email LIKE $1", &[&pattern])
            .await;
    }
}

fn panel_config() -> RuntimeConfig {
    RuntimeConfig {
        panel: Some(
            serde_json::from_value(serde_json::json!({
                "database_url": "host=127.0.0.1 port=55432 user=postgres dbname=sub2api_rust_panel_test",
                "jwt_secret": SECRET,
                "run_mode": "standard"
            }))
            .unwrap(),
        ),
        ..RuntimeConfig::default()
    }
}

async fn call(credential: Option<&str>, query: Option<&str>) -> (StatusCode, serde_json::Value) {
    call_from(credential, query, None).await
}

async fn call_from(
    credential: Option<&str>,
    query: Option<&str>,
    peer: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let uri = match query {
        Some(query) => format!("/v1/chat/completions?{query}"),
        None => "/v1/chat/completions".to_owned(),
    };
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("X-Forwarded-For", "192.0.2.77")
        .header("X-Real-IP", "192.0.2.77");
    if let Some(peer) = peer {
        builder = builder.extension(axum::extract::ConnectInfo(
            peer.parse::<std::net::SocketAddr>().unwrap(),
        ));
    }
    if let Some(credential) = credential {
        builder = builder.header("authorization", format!("Bearer {credential}"));
    }
    let response = application(panel_config())
        .unwrap()
        .oneshot(
            builder
                .body(Body::from(r#"{"model":"test","messages":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn database_api_keys_control_the_relay_route_policy() {
    let mut f = Fixture::new().await;
    // Missing / invalid credentials are refused before any upstream work.
    let (status, body) = call(None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "API_KEY_REQUIRED");
    let (status, body) = call(Some("sk-not-in-database"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "INVALID_API_KEY");
    assert!(!body.to_string().contains("sk-not-in-database"));

    // A live key passes the auth gate; the mock relay is disabled by default, so
    // the observable result is the explicit no-upstream refusal, not 401.
    let user = f.user("active", "10.00000000").await;
    let live = format!("sk-{}-live", f.prefix);
    f.key(user, &live, "active", Some("5.00000000"), "0.00000000")
        .await;
    let (status, body) = call(Some(&live), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "no_upstream");

    // Disabled key.
    let disabled = format!("sk-{}-disabled", f.prefix);
    f.key(user, &disabled, "disabled", None, "0").await;
    let (status, body) = call(Some(&disabled), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "API_KEY_DISABLED");

    // Quota exhausted at runtime, not just by status.
    let exhausted = format!("sk-{}-quota", f.prefix);
    f.key(user, &exhausted, "active", Some("1.00000000"), "1.00000000")
        .await;
    let (status, body) = call(Some(&exhausted), None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["code"], "API_KEY_QUOTA_EXHAUSTED");

    // Inactive user.
    let inactive = f.user("disabled", "10.00000000").await;
    let inactive_key = format!("sk-{}-inactive", f.prefix);
    f.key(inactive, &inactive_key, "active", None, "0").await;
    let (status, body) = call(Some(&inactive_key), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "USER_INACTIVE");

    // Expired by timestamp even when status is still active.
    let expiring = format!("sk-{}-expired", f.prefix);
    let id = f.key(user, &expiring, "active", None, "0").await;
    f.db.execute(
        "UPDATE public.api_keys SET expires_at=NOW()-INTERVAL '1 hour' WHERE id=$1",
        &[&id],
    )
    .await
    .unwrap();
    let (status, body) = call(Some(&expiring), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "API_KEY_EXPIRED");

    // Query-string credentials are explicitly deprecated.
    let (status, body) = call(None, Some("api_key=sk-legacy")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "api_key_in_query_deprecated");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn exhausted_rate_windows_block_but_expired_windows_do_not() {
    let mut f = Fixture::new().await;
    let user = f.user("active", "10.00000000").await;
    let cases = [
        (
            "5h",
            "rate_limit_5h",
            "usage_5h",
            "window_5h_start",
            "api key 5小时限额已用完",
        ),
        (
            "1d",
            "rate_limit_1d",
            "usage_1d",
            "window_1d_start",
            "api key 日限额已用完",
        ),
        (
            "7d",
            "rate_limit_7d",
            "usage_7d",
            "window_7d_start",
            "api key 7天限额已用完",
        ),
    ];
    for (suffix, limit_column, usage_column, window_column, message) in cases {
        let credential = format!("sk-{}-rate-{suffix}", f.prefix);
        let id = f.key(user, &credential, "active", None, "0").await;
        let sql = format!(
            "UPDATE public.api_keys SET {limit_column}=1,{usage_column}=1,{window_column}=NOW() WHERE id=$1"
        );
        f.db.execute(&sql, &[&id]).await.unwrap();
        let (status, body) = call(Some(&credential), None).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{suffix}");
        assert_eq!(body["error"]["type"], "rate_limit_exceeded", "{suffix}");
        assert_eq!(body["error"]["message"], message, "{suffix}");
    }

    let stale = format!("sk-{}-rate-stale", f.prefix);
    let id = f.key(user, &stale, "active", None, "0").await;
    f.db.execute(
        "UPDATE public.api_keys SET rate_limit_5h=1,usage_5h=10,window_5h_start=NOW()-INTERVAL '6 hours' WHERE id=$1",
        &[&id],
    ).await.unwrap();
    let (status, body) = call(Some(&stale), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "no_upstream");

    let uninitialized = format!("sk-{}-rate-uninitialized", f.prefix);
    let id = f.key(user, &uninitialized, "active", None, "0").await;
    f.db.execute(
        "UPDATE public.api_keys SET rate_limit_5h=1,usage_5h=10,window_5h_start=NULL WHERE id=$1",
        &[&id],
    )
    .await
    .unwrap();
    let (status, body) = call(Some(&uninitialized), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "no_upstream");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn stored_ip_restrictions_act_on_the_connection_peer() {
    let mut f = Fixture::new().await;
    let owner = f.user("active", "10").await;
    let secret = format!("sk-{}-ip", f.prefix);
    let id = f.key(owner, &secret, "active", None, "0").await;
    f.db.execute(
        r#"UPDATE public.api_keys SET ip_whitelist='["192.0.2.128/24","2001:db8:1234::/48"]'::jsonb,
                   ip_blacklist='["192.0.2.30","2001:db8:1234:5::/64"]'::jsonb WHERE id=$1"#,
        &[&id],
    )
    .await
    .unwrap();
    let outsiders = [
        "198.51.100.2:443",
        "192.0.2.30:443",
        "[::ffff:192.0.2.30]:443",
        "[2001:db8:1234:5::1]:443",
    ];
    let insiders = [
        "192.0.2.77:443",
        "[::ffff:192.0.2.77]:443",
        "[2001:db8:1234:4::1]:443",
    ];
    let mut denied = Vec::new();
    let mut allowed = Vec::new();
    for addr in outsiders {
        denied.push(call_from(Some(&secret), None, Some(addr)).await);
    }
    for addr in insiders {
        allowed.push(call_from(Some(&secret), None, Some(addr)).await);
    }
    denied.push(call_from(Some(&secret), None, None).await);
    f.db.execute(r#"UPDATE public.api_keys SET ip_whitelist='null'::jsonb,ip_blacklist='["invalid stored rule"]'::jsonb WHERE id=$1"#, &[&id]).await.unwrap();
    denied.push(call_from(Some(&secret), None, Some(insiders[0])).await);
    f.db.execute(
        "UPDATE public.api_keys SET ip_blacklist='[]'::jsonb WHERE id=$1",
        &[&id],
    )
    .await
    .unwrap();
    allowed.push(call_from(Some(&secret), None, None).await);
    f.cleanup().await;
    f.db.execute("DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap();
    for (status, body) in denied {
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "ACCESS_DENIED");
    }
    for (status, body) in allowed {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "no_upstream");
    }
}
