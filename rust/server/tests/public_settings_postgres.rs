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
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,NOW())",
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

async fn public_request(
    app: &axum::Router,
    path: &str,
    peer: &str,
    forwarded: &str,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .extension(axum::extract::ConnectInfo(
                    peer.parse::<std::net::SocketAddr>().unwrap(),
                ))
                .header("x-forwarded-for", forwarded)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn public_settings_share_the_public_ip_budget_without_exposing_it() {
    const KEY: &str = "panel_rate_limit_settings";
    const PUBLIC: &str = "/api/v1/settings/public";
    const PLAZA: &str = "/api/v1/model-plaza";
    let f = Fixture::new().await;
    let app = application(panel_config()).unwrap();
    let before =
        f.db.query_opt("SELECT value FROM public.settings WHERE key=$1", &[&KEY])
            .await
            .unwrap();
    let limits = r#"{"enabled":true,"public_ip_rpm":1}"#;
    f.db.execute("INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&KEY,&limits]).await.unwrap();
    let result = tokio::spawn(async move {
        let first = public_request(&app, PUBLIC, "203.0.113.7:1000", "127.0.0.1").await;
        assert_eq!(first.status(), StatusCode::OK);
        let bytes = first.into_body().collect().await.unwrap().to_bytes();
        let envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(envelope["data"].get(KEY).is_none());
        for (path, peer) in [
            (PUBLIC, "[::ffff:203.0.113.7]:2000"),
            (PLAZA, "203.0.113.7:3000"),
            ("/api/v1/settings/email-unsubscribe", "203.0.113.7:4000"),
        ] {
            let denied = public_request(&app, path, peer, "203.0.113.8").await;
            assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
            let seconds = denied.headers()["retry-after"].to_str().unwrap().parse::<u64>().unwrap();
            assert!((1..=60).contains(&seconds));
            let bytes = denied.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), serde_json::json!({
                "code":"RATE_LIMITED", "message":"Too many requests, please slow down and try again later"
            }));
        }
        for peer in ["203.0.113.8:1000", "127.0.0.1:1000", "127.0.0.1:1001"] {
            let allowed = public_request(&app, PUBLIC, peer, "203.0.113.7").await;
            assert_eq!(allowed.status(), StatusCode::OK);
        }
    }).await;
    let restored = if let Some(row) = before {
        let value: Option<String> = row.get(0);
        f.db.execute(
            "UPDATE public.settings SET value=$3 WHERE key=$1 AND value=$2",
            &[&KEY, &limits, &value],
        )
        .await
    } else {
        f.db.execute(
            "DELETE FROM public.settings WHERE key=$1 AND value=$2",
            &[&KEY, &limits],
        )
        .await
    };
    assert_eq!(restored.unwrap(), 1);
    result.unwrap();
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
    f.set("table_default_page_size", "10000").await;
    f.set("table_page_size_options", "[50,10,10,2,1001]").await;
    f.set("balance_low_notify_threshold", "-1").await;
    // Original payment storage uses this uppercase key, not the DTO field name.
    f.set("BALANCE_PAYMENT_DISABLED", "true").await;
    f.set("password_reset_enabled", "true").await;
    f.set("email_verify_enabled", "false").await;
    f.set("channel_monitor_enabled", "disabled").await;
    f.set("channel_monitor_hide_user_ranking", "enabled").await;
    f.set("linuxdo_connect_enabled", "true").await;
    f.set("dingtalk_connect_enabled", "true").await;
    f.set("oidc_connect_enabled", "true").await;
    f.set("oidc_connect_provider_name", "  Example SSO  ").await;
    f.set("turnstile_site_key", "public-site-key-synthetic")
        .await;
    f.set("custom_menu_items", r#"[{"id":"public","label":"Visible","visibility":"user","url":"/public","extra_secret":"must-not-leak"},{"id":"private-admin-menu","label":"Hidden","visibility":"admin","url":"/admin/private"}]"#).await;
    f.set("custom_endpoints", r#"[{"name":"Example","endpoint":"https://example.invalid","description":"Example","extra_secret":"endpoint-secret"}]"#).await;
    f.set("login_agreement_documents", r#"[{"id":" TERMS ","title":"  Terms  ","content_md":"  Hello  ","extra_secret":"agreement-secret"},{"id":"terms","title":"Second","content_md":""}]"#).await;
    let (status, body) = get_public().await;
    // Clean up before assertions so a regression does not leave test fixtures behind.
    f.cleanup().await;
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
    assert_eq!(data["table_page_size_options"], serde_json::json!([10, 50]));
    assert_eq!(data["balance_low_notify_threshold"], 0.0);
    assert_eq!(data["payment_balance_disabled"], true);
    // Reset requires email verification. These monitor settings accept the
    // original's broader false/true spellings rather than literal equality.
    assert_eq!(data["password_reset_enabled"], false);
    assert_eq!(data["channel_monitor_enabled"], false);
    assert_eq!(data["channel_monitor_hide_user_ranking"], true);
    assert_eq!(data["linuxdo_oauth_enabled"], true);
    assert_eq!(data["dingtalk_oauth_enabled"], true);
    assert_eq!(data["oidc_oauth_enabled"], true);
    assert_eq!(data["oidc_oauth_provider_name"], "Example SSO");
    assert_eq!(data["turnstile_site_key"], "public-site-key-synthetic");
    // The public DTO omits admin-only items and unknown stored properties.
    assert_eq!(data["custom_menu_items"].as_array().unwrap().len(), 1);
    assert_eq!(data["custom_menu_items"][0]["id"], "public");
    assert!(data["custom_menu_items"][0].get("extra_secret").is_none());
    assert!(data["custom_endpoints"][0].get("extra_secret").is_none());
    assert_eq!(
        data["login_agreement_documents"][0],
        serde_json::json!({"id":"terms","title":"Terms","content_md":"Hello"})
    );
    assert_eq!(data["login_agreement_documents"][1]["id"], "terms-2");
    // Golden from Go encoding/json and SHA-256, independent of the Rust implementation.
    assert_eq!(data["login_agreement_updated_at"], "2026-03-31");
    assert_eq!(data["login_agreement_mode"], "modal");
    assert_eq!(data["login_agreement_revision"], "d63c86cf310cea0f");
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

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn public_registration_email_suffixes_match_go() {
    let cases: &[(&str, &[&str])] = &[
        (r#"["@a.com",1]"#, &[]),
        (r#"["@a.com",{"unused":"value"}]"#, &[]),
        (r#"["@A.COM",null]"#, &["@a.com"]),
        (
            r#"[" Example.COM ","@example.com","*.EDU.CN","bad_domain","-bad.com","bad-.com","@a","a.com.","","K.İO"]"#,
            &["@example.com", "*.edu.cn", "@k.io"],
        ),
        ("null", &[]),
        ("{}", &[]),
        ("[", &[]),
    ];
    let mut actual = Vec::with_capacity(cases.len());
    for &(raw, _) in cases {
        let mut f = Fixture::new().await;
        f.set("registration_email_suffix_whitelist", raw).await;
        let (status, body) = get_public().await;
        f.cleanup().await;
        actual.push((
            status,
            body["data"]["registration_email_suffix_whitelist"].clone(),
        ));
    }
    for ((status, suffixes), &(raw, expected)) in actual.into_iter().zip(cases) {
        assert_eq!(status, StatusCode::OK, "input: {raw}");
        assert_eq!(suffixes, serde_json::json!(expected), "input: {raw}");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn public_channel_monitor_settings_match_go() {
    let cases = [
        (" V2 ", " +3 ", "v2", 15),
        ("experimental", "9000", "v1", 3600),
        ("v1", "-9", "v1", 0),
        ("v1", "0", "v1", 0),
        ("", "", "v1", 60),
        (" V2", "NaN", "v2", 60),
        ("v2", "9223372036854775808", "v2", 60),
        ("v2", "35", "v2", 35),
    ];
    for (mode, interval, expected_mode, expected_interval) in cases {
        let mut f = Fixture::new().await;
        f.set("channel_monitor_default_interval_seconds", interval)
            .await;
        // Migration 195 seeds v1. Override only that known disposable row and
        // restore the value without changing its identity or timestamp.
        let changed = f.db.execute(
            "UPDATE public.settings SET value=$1 WHERE key='channel_monitor_mode' AND value='v1'",
            &[&mode],
        ).await.unwrap();
        if changed != 1 {
            f.cleanup().await;
            panic!("expected the untouched migration 195 channel monitor default");
        }
        let result = tokio::spawn(get_public()).await;
        let restored = f.db.execute(
            "UPDATE public.settings SET value='v1' WHERE key='channel_monitor_mode' AND value=$1",
            &[&mode],
        ).await;
        f.cleanup().await;
        assert_eq!(restored.unwrap(), 1);
        let (status, body) = result.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["data"]["channel_monitor_mode"], expected_mode,
            "mode input: {mode:?}"
        );
        assert_eq!(
            body["data"]["channel_monitor_default_interval_seconds"], expected_interval,
            "interval input: {interval:?}"
        );
    }
}
