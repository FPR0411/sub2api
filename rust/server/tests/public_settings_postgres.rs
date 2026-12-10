//! Real-PostgreSQL proof for the public settings projection route.
//! Only the fixed disposable panel database is touched; rows are cleaned up.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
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
    keys: Vec<String>,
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
            keys: Vec::new(),
        }
    }
    async fn set(&mut self, key: &'static str, value: &str) {
        let key = key.to_owned();
        self.keys.push(key.clone());
        self.db
            .execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,NOW()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
                &[&key, &value],
            )
            .await
            .unwrap();
    }
    async fn cleanup(&mut self) {
        for key in self.keys.drain(..) {
            let _ = self
                .db
                .execute("DELETE FROM public.settings WHERE key=$1", &[&key])
                .await;
        }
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

async fn get_public() -> (StatusCode, serde_json::Value) {
    let response = application(panel_config())
        .unwrap()
        .oneshot(
            Request::builder()
                .uri("/api/v1/settings/public")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn public_settings_are_read_from_the_real_table_with_original_defaults() {
    let mut f = Fixture::new().await;
    f.set("site_name", "  Synthetic Site  ").await;
    f.set("promo_code_enabled", "true").await;
    f.set("table_page_size_options", "[10,20,50]").await;
    f.set("payment_balance_disabled", "true").await;
    f.set("turnstile_site_key", "public-site-key-synthetic")
        .await;
    let (status, body) = get_public().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["code"], 0);
    assert_eq!(body["message"], "success");
    let data = &body["data"];
    // The exact strings the Vue shell binds to must be present.
    for key in [
        "registration_enabled",
        "email_verify_enabled",
        "totp_enabled",
        "passkey_enabled",
        "turnstile_enabled",
        "site_name",
        "site_logo",
        "site_subtitle",
        "backend_mode_enabled",
        "payment_enabled",
        "subscription_enabled",
        "server_timezone",
        "server_utc_offset",
        "version",
    ] {
        assert!(data.get(key).is_some(), "missing public field {key}");
    }
    // Original defaults: promo code enabled unless explicitly false, subscription
    // enabled unless explicitly false, site name fallback, page size default.
    assert_eq!(data["promo_code_enabled"], true);
    assert_eq!(data["subscription_enabled"], true);
    assert_eq!(data["site_name"], "  Synthetic Site  ");
    assert_eq!(
        data["site_subtitle"],
        "Subscription to API Conversion Platform"
    );
    assert_eq!(data["table_default_page_size"], 20);
    assert_eq!(
        data["table_page_size_options"],
        serde_json::json!([10, 20, 50])
    );
    assert_eq!(data["payment_balance_disabled"], true);
    assert_eq!(data["turnstile_site_key"], "public-site-key-synthetic");
    // Secrets that must never appear in the public shell.
    let text = body.to_string();
    for forbidden in [
        "turnstile_secret",
        "tencent_captcha_secret",
        "aliyun_captcha_secret",
        "jwt_secret",
        "database_url",
        SECRET,
    ] {
        assert!(!text.contains(forbidden), "leaked {forbidden}");
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unconfigured_panel_does_not_invent_public_settings() {
    let response = application(RuntimeConfig::default())
        .unwrap()
        .oneshot(
            Request::builder()
                .uri("/api/v1/settings/public")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(body.get("data").is_none());
    assert_eq!(body["code"], 503);
}
