//! Opt-in real-PostgreSQL HTTP proof for the two panel profile routes.
//! Synthetic users only; the fixed disposable database is asserted before writes.
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use std::{
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};
use sub2api_auth::{JwtSecret, access_claims, derived_token_version, sign_hs256};
use sub2api_server::{application, config::RuntimeConfig};
use sub2api_store::{LocalStore, StoreLimits};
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
    users: Vec<i64>,
    accounts: Vec<i64>,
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
                "rust-panel-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ),
            users: Vec::new(),
            accounts: Vec::new(),
        }
    }
    async fn user(&mut self, role: &str) -> (i64, String, i64) {
        let email = format!("{}-{}@example.invalid", self.prefix, self.users.len());
        let password = format!("synthetic-password-{}", self.users.len());
        let row = self
            .db
            .query_one(
                "INSERT INTO public.users(email,password_hash,username,role,balance,frozen_balance,total_recharged,concurrency,rpm_limit) VALUES($1,$2,$3,$4,12.5,0,3.25,4,60) RETURNING id",
                &[&email, &password, &format!("panel-user-{}", self.users.len()), &role],
            )
            .await
            .unwrap();
        let id = row.get::<_, i64>(0);
        self.users.push(id);
        let version = derived_token_version(&email, &password, 0);
        (id, email, version)
    }
    async fn cleanup(&mut self) {
        for id in self.users.drain(..) {
            // Deterministic child cleanup for the synthetic user only.
            for table in ["auth_identities", "user_avatars", "user_allowed_groups"] {
                let _ = self
                    .db
                    .execute(
                        &format!("DELETE FROM public.{table} WHERE user_id=$1"),
                        &[&id],
                    )
                    .await;
            }
            let _ = self
                .db
                .execute("DELETE FROM public.users WHERE id=$1", &[&id])
                .await;
        }
        for id in self.accounts.drain(..) {
            let _ = self
                .db
                .execute("DELETE FROM public.accounts WHERE id=$1", &[&id])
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

async fn get(path: &str, token: &str) -> (StatusCode, serde_json::Value) {
    get_in_language(path, token, "").await
}

async fn get_in_language(
    path: &str,
    token: &str,
    language: &str,
) -> (StatusCode, serde_json::Value) {
    panel_request(axum::http::Method::GET, path, token, language).await
}

async fn panel_request(
    method: axum::http::Method,
    path: &str,
    token: &str,
    language: &str,
) -> (StatusCode, serde_json::Value) {
    panel_request_with_config(panel_config(), method, path, token, language).await
}

async fn panel_request_with_config(
    config: RuntimeConfig,
    method: axum::http::Method,
    path: &str,
    token: &str,
    language: &str,
) -> (StatusCode, serde_json::Value) {
    panel_router_request(application(config).unwrap(), method, path, token, language).await
}

async fn panel_router_request(
    router: axum::Router,
    method: axum::http::Method,
    path: &str,
    token: &str,
    language: &str,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("accept-language", language);
    request = request.header("user-agent", "sub2api-rust-panel-test/1.0");
    let mut request = request.body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

fn signed_token(id: i64, email: &str, role: &str, version: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = access_claims(id, email, role, version, "", "", now, 600).unwrap();
    sign_hs256(&claims, &JwtSecret::new(SECRET.as_bytes())).unwrap()
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn real_jwt_and_database_produce_original_profile_envelope() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let token = signed_token(id, &email, "user", version);
    let (status, body) = get("/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["code"], 0);
    assert_eq!(body["message"], "success");
    let data = &body["data"];
    assert_eq!(data["id"], id);
    assert_eq!(data["email"], email);
    assert_eq!(data["role"], "user");
    assert_eq!(data["status"], "active");
    assert_eq!(data["run_mode"], "standard");
    assert_eq!(data["balance"], 12.5);
    assert_eq!(data["frozen_balance"], 0.0);
    assert_eq!(data["total_recharged"], 3.25);
    assert_eq!(data["concurrency"], 4);
    assert_eq!(data["rpm_limit"], 60);
    assert_eq!(data["identities"]["email"]["bound"], true);
    assert_eq!(data["identities"]["email"]["bound_count"], 1);
    assert_eq!(data["auth_bindings"], data["identities"]);
    // /api/v1/user/profile is the same payload without run_mode.
    let (status, body) = get("/api/v1/user/profile", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["data"].get("run_mode").is_none());
    assert_eq!(body["data"]["id"], id);

    // A token expired by the clock is refused by the middleware path.
    let expired = {
        let claims = access_claims(id, &email, "user", version, "", "", 1_000, 1).unwrap();
        sign_hs256(&claims, &JwtSecret::new(SECRET.as_bytes())).unwrap()
    };
    let (status, body) = get("/api/v1/auth/me", &expired).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "TOKEN_EXPIRED");

    // The password-derived version mismatch is a revocation, not an invalid token.
    let stale = signed_token(id, &email, "user", version ^ 0x1234);
    let (status, body) = get("/api/v1/auth/me", &stale).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "TOKEN_REVOKED");

    // A signed token for a nonexistent user never invents a profile.
    let ghost = signed_token(id + 9_999_999, &email, "user", version);
    let (status, body) = get("/api/v1/auth/me", &ghost).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "USER_NOT_FOUND");

    // Inactive accounts are refused after the database read.
    f.db.execute(
        "UPDATE public.users SET status='disabled' WHERE id=$1",
        &[&id],
    )
    .await
    .unwrap();
    let (status, body) = get("/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "USER_INACTIVE");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn backend_mode_and_session_binding_use_stored_settings() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let token = signed_token(id, &email, "user", version);
    async fn set(f: &Fixture, key: &str, value: &str) {
        f.db.execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,NOW()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
                &[&key, &value],
            )
            .await
            .unwrap();
    }
    set(&f, "backend_mode_enabled", "true").await;
    let (status, body) = get("/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], 403);
    set(&f, "backend_mode_enabled", "false").await;

    // A bound token presented from a different user agent must not match.
    let bound = {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let hash = sub2api_auth::session_binding_hash("127.0.0.1", "original-agent/1.0");
        let claims = access_claims(id, &email, "user", version, "", &hash, now, 600).unwrap();
        sign_hs256(&claims, &JwtSecret::new(SECRET.as_bytes())).unwrap()
    };
    // Binding is disabled by default: the mismatched fingerprint is ignored.
    let (status, _) = get("/api/v1/auth/me", &bound).await;
    assert_eq!(status, StatusCode::OK);
    set(&f, "session_binding_enabled", "true").await;
    let (status, body) = get("/api/v1/auth/me", &bound).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "SESSION_BINDING_MISMATCH");
    f.db.execute("DELETE FROM public.audit_logs WHERE actor_user_id=$1 AND action='auth.session_binding.mismatch'", &[&id]).await.unwrap();
    set(&f, "session_binding_enabled", "false").await;

    // A positive configured budget admits the first authenticated request.
    set(
        &f,
        "panel_rate_limit_settings",
        r#"{"enabled":true,"user_rpm":10}"#,
    )
    .await;
    let (status, body) = get("/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    set(&f, "panel_rate_limit_settings", r#"{"enabled":false}"#).await;
    let (status, _) = get("/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::OK);

    for key in [
        "backend_mode_enabled",
        "session_binding_enabled",
        "panel_rate_limit_settings",
    ] {
        let _ =
            f.db.execute("DELETE FROM public.settings WHERE key=$1", &[&key])
                .await;
    }
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn panel_rate_limits_stack_by_user_across_usage_routes() {
    let mut f = Fixture::new().await;
    let (one, email, version) = f.user("user").await;
    let user = signed_token(one, &email, "user", version);
    let (two, email, version) = f.user("user").await;
    let other = signed_token(two, &email, "user", version);
    let (admin, email, version) = f.user("admin").await;
    let admin = signed_token(admin, &email, "admin", version);
    let key = "panel_rate_limit_settings";
    let before: Option<(String, SystemTime)> =
        f.db.query_opt(
            "SELECT value,updated_at FROM public.settings WHERE key=$1",
            &[&key],
        )
        .await
        .unwrap()
        .map(|row| (row.get(0), row.get(1)));
    f.db.execute(
        "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,NOW()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
        &[&key, &r#"{"enabled":true,"user_rpm":3,"heavy_rpm":1,"exempt_admin":true}"#],
    ).await.unwrap();
    let router = application(panel_config()).unwrap();
    let get = |path, token| {
        panel_router_request(router.clone(), axum::http::Method::GET, path, token, "")
    };
    let profile = "/api/v1/auth/me";
    let heavy = "/api/v1/usage/dashboard/stats";
    let another_heavy = "/api/v1/usage/stats?start_date=invalid";
    let failed_auth = get(heavy, "bad-token").await;
    let first = get(heavy, &user).await;
    let blocked_heavy = get(another_heavy, &user).await;
    let light = get(profile, &user).await;
    let blocked_global = get(profile, &user).await;
    let isolated = get(heavy, &other).await;
    let admin_first = get(heavy, &admin).await;
    let admin_second = get(heavy, &admin).await;
    let retry = router
        .oneshot(
            Request::builder()
                .uri(heavy)
                .header("authorization", format!("Bearer {user}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if let Some((value, updated)) = before {
        f.db.execute(
            "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
            &[&key, &value, &updated],
        )
        .await
        .unwrap();
    } else {
        f.db.execute("DELETE FROM public.settings WHERE key=$1", &[&key])
            .await
            .unwrap();
    }
    f.cleanup().await;
    assert_eq!(failed_auth.0, StatusCode::UNAUTHORIZED);
    for allowed in [first, light, isolated, admin_first, admin_second] {
        assert_eq!(allowed.0, StatusCode::OK, "{}", allowed.1);
    }
    let expected = (
        StatusCode::TOO_MANY_REQUESTS,
        serde_json::json!({"code":"RATE_LIMITED",
        "message":"Too many requests, please slow down and try again later"}),
    );
    assert_eq!(blocked_heavy, expected);
    assert_eq!(blocked_global, expected);
    assert!(retry.is_some_and(|seconds| (1..=60).contains(&seconds)));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn avatar_and_auth_identities_are_read_from_the_database() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    f.db.execute(
        "INSERT INTO public.user_avatars(user_id,storage_provider,storage_key,url,content_type,byte_size,sha256) VALUES($1,'local','stored-secret-key','/api/v1/user/avatar/local','image/png',5,'private-sha')",
        &[&id],
    )
    .await
    .unwrap();
    let provider_key = format!("{}-ldo-key", f.prefix);
    let provider_subject = format!("{}-ldo-subject", f.prefix);
    f.db.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata) VALUES($1,'linuxdo',$2,$3,'{\"display_name\":\"Bound Alice\",\"avatar_url\":\"/api/v1/user/avatar/local\",\"secret\":\"never-public\"}'::jsonb)",
        &[&id, &provider_key, &provider_subject],
    )
    .await
    .unwrap();
    // Confirm the shared store repository sees the same synthetic rows before
    // relying on the HTTP layer's reading of them.
    let store = LocalStore::new_local(pg(), StoreLimits::default()).unwrap();
    let extras = store.profile_extras_by_id(id).await.unwrap();
    assert_eq!(
        extras.avatar.as_ref().unwrap().url,
        "/api/v1/user/avatar/local"
    );
    assert_eq!(extras.identities.len(), 1);

    let token = signed_token(id, &email, "user", version);
    let (status, body) = get("/api/v1/auth/me", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["avatar_url"], "/api/v1/user/avatar/local");
    assert_eq!(
        body["data"]["identities"]["linuxdo"]["display_name"],
        "Bound Alice"
    );
    assert_eq!(body["data"]["identities"]["linuxdo"]["bound"], true);
    assert_eq!(body["data"]["linuxdo_bound"], true);
    assert_eq!(
        body["data"]["avatar_source"],
        serde_json::json!({"provider":"linuxdo","source":"linuxdo"})
    );
    let text = body.to_string();
    assert!(!text.contains("never-public"));
    assert!(!text.contains("stored-secret-key"));
    assert!(!text.contains("private-sha"));

    let _ =
        f.db.execute(
            "DELETE FROM public.auth_identities WHERE user_id=$1",
            &[&id],
        )
        .await;
    let _ =
        f.db.execute("DELETE FROM public.user_avatars WHERE user_id=$1", &[&id])
            .await;
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn user_group_rates_are_scoped_to_the_signed_in_user() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let (other_id, _, _) = f.user("user").await;
    let (empty_id, empty_email, empty_version) = f.user("user").await;
    let groups: Vec<i64> = f.db.query(
        "INSERT INTO public.groups(name) SELECT $1::text || '-rates-' || i::text FROM generate_series(1,3) AS i RETURNING id",
        &[&f.prefix],
    ).await.unwrap().iter().map(|row| row.get(0)).collect();
    f.db.execute(
        "INSERT INTO public.user_group_rate_multipliers(user_id,group_id,rate_multiplier,rpm_override) VALUES($1,$3,1.125,NULL),($1,$4,NULL,17),($2,$5,2.75,NULL)",
        &[&id, &other_id, &groups[0], &groups[1], &groups[2]],
    ).await.unwrap();
    let token = signed_token(id, &email, "user", version);
    let empty_token = signed_token(empty_id, &empty_email, "user", empty_version);
    let (status, body) = get("/api/v1/groups/rates", &token).await;
    let (empty_status, empty_body) = get("/api/v1/groups/rates", &empty_token).await;
    f.db.execute(
        "DELETE FROM public.user_group_rate_multipliers WHERE user_id IN ($1,$2)",
        &[&id, &other_id],
    )
    .await
    .unwrap();
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();
    f.cleanup().await;
    assert_eq!(
        status,
        StatusCode::OK,
        "route should serve the actual user rates: {body}"
    );
    assert_eq!(
        body,
        serde_json::json!({"code":0,"message":"success","data":{(groups[0].to_string()):1.125}})
    );
    assert_eq!(
        empty_status,
        StatusCode::OK,
        "user without overrides: {empty_body}"
    );
    assert_eq!(empty_body["data"], serde_json::json!({}));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn over_limit_user_group_rates_never_return_a_partial_map() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let group_prefix = format!("{}-rate-cap-", f.prefix);
    let token = signed_token(id, &email, "user", version);
    f.db.execute(
        "WITH g AS (INSERT INTO public.groups(name) SELECT $2::text || i::text FROM generate_series(1,1024) AS i RETURNING id) INSERT INTO public.user_group_rate_multipliers(user_id,group_id,rate_multiplier) SELECT $1,g.id,1 FROM g",
        &[&id, &group_prefix],
    ).await.unwrap();
    let (limit_status, limit_body) = get("/api/v1/groups/rates", &token).await;
    f.db.execute(
        "WITH g AS (INSERT INTO public.groups(name) VALUES($2::text || 'overflow') RETURNING id) INSERT INTO public.user_group_rate_multipliers(user_id,group_id,rate_multiplier) SELECT $1,g.id,1 FROM g",
        &[&id, &group_prefix],
    ).await.unwrap();
    let (status, body) = get("/api/v1/groups/rates", &token).await;
    f.db.execute(
        "DELETE FROM public.user_group_rate_multipliers WHERE user_id=$1",
        &[&id],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.groups WHERE starts_with(name,$1)",
        &[&group_prefix],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(limit_status, StatusCode::OK);
    assert_eq!(limit_body["data"].as_object().unwrap().len(), 1024);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        body,
        serde_json::json!({"code":500,"message":"Failed to load user group rates"})
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn available_groups_use_binding_permissions_and_localized_public_fields() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("admin").await;
    let (empty_id, empty_email, empty_version) = f.user("user").await;
    f.db.execute(
        "UPDATE public.users SET restrict_public_groups=true WHERE id IN ($1,$2)",
        &[&id, &empty_id],
    )
    .await
    .unwrap();
    let groups = f.db.query(
        "INSERT INTO public.groups(name,subscription_type,is_exclusive,sort_order,status) SELECT $1::text || '-' || tag, kind, exclusive, rank, status FROM (VALUES ('allowed','standard',true,20,'active'),('future','subscription',true,0,'active'),('plain','standard',false,0,'active'),('allow-only','subscription',false,0,'active'),('expired','subscription',false,0,'active'),('inactive','standard',false,0,'inactive')) AS x(tag,kind,exclusive,rank,status) RETURNING id,name",
        &[&f.prefix],
    ).await.unwrap();
    let ids: std::collections::BTreeMap<_, i64> = groups
        .iter()
        .map(|r| (r.get::<_, String>(1), r.get(0)))
        .collect();
    let group = |tag: &str| ids[&format!("{}-{tag}", f.prefix)];
    let (allowed, future, plain, allow_only, expired, inactive) = (
        group("allowed"),
        group("future"),
        group("plain"),
        group("allow-only"),
        group("expired"),
        group("inactive"),
    );
    f.db.execute("UPDATE public.groups SET description=NULL, i18n=$2::text::jsonb WHERE id=$1", &[&allowed,&r#"{"zh":{"name":"Fallback name","description":"Do not use this"},"zh-CN":{"name":"Localized group","description":""}}"#]).await.unwrap();
    f.db.execute(
        "INSERT INTO public.user_allowed_groups(user_id,group_id) VALUES($1,$2),($1,$3),($1,$4)",
        &[&id, &allowed, &allow_only, &inactive],
    )
    .await
    .unwrap();
    f.db.execute("INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at) VALUES($1,$2,NOW()+INTERVAL '1 day',NOW()+INTERVAL '2 days'),($1,$3,NOW(),NOW()+INTERVAL '1 day'),($1,$4,NOW()-INTERVAL '2 days',NOW()-INTERVAL '1 day')", &[&id,&future,&plain,&expired]).await.unwrap();
    f.db.execute(
        "UPDATE public.groups SET video_model_prices=$2::text::jsonb, reasoning_effort_mappings=$3::text::jsonb, created_at='2026-01-02T03:04:05.120000Z' WHERE id=$1",
        &[&future, &r#"{"xai/grok-video":{"HD":0,"4k":9},"grok-video":{"sd":1,"fhd":-1}}"#, &r#"[{"from":"low","to":"high","model":"","ignored":true}]"#],
    ).await.unwrap();
    let auth = signed_token(id, &email, "admin", version);
    let empty = signed_token(empty_id, &empty_email, "user", empty_version);
    let (status, body) =
        get_in_language("/api/v1/groups/available", &auth, "en;q=0.2,zh_CN;q=0.9").await;
    let (empty_status, empty_body) = get("/api/v1/groups/available", &empty).await;
    f.cleanup().await;
    let group_ids: Vec<i64> = ids.values().copied().collect();
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&group_ids])
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let data = body["data"].as_array().unwrap();
    assert_eq!(
        data.iter()
            .map(|g| g["id"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![future, allowed]
    );
    assert_eq!(
        data[0]["video_model_prices"],
        serde_json::json!({"grok-imagine-video":{"480p":1.0,"720p":0.0}})
    );
    assert_eq!(
        data[0]["reasoning_effort_mappings"],
        serde_json::json!([{"from":"low","to":"high"}])
    );
    assert_eq!(data[0]["created_at"], "2026-01-02T03:04:05.12Z");
    let row = &data[1];
    assert_eq!(row["name"], "Localized group");
    assert_eq!(row["description"], "");
    assert_eq!(row["daily_limit_usd"], serde_json::Value::Null);
    assert_eq!(row["reasoning_effort_mappings"], serde_json::json!([]));
    for absent in [
        "i18n",
        "sort_order",
        "model_routing",
        "account_count",
        "video_model_prices",
    ] {
        assert!(row.get(absent).is_none(), "unexpected {absent}");
    }
    assert_eq!(row.as_object().unwrap().len(), 49);
    assert_eq!(empty_status, StatusCode::OK);
    assert_eq!(empty_body["data"], serde_json::json!([]));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn owned_key_detail_preserves_stored_fields_and_effective_usage() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, other_email, other_version) = f.user("user").await;
    let group_name = format!("{}-key-detail", f.prefix);
    let group_id: i64 = f.db.query_one(
        "INSERT INTO public.groups(name,i18n) VALUES($1,'{\"zh\":{\"name\":\"Translated group\"}}') RETURNING id",
        &[&group_name],
    ).await.unwrap().get(0);
    let synthetic = format!("synthetic-{}", f.prefix);
    let key_id: i64 = f.db.query_one(
        "INSERT INTO public.api_keys(user_id,key,name,group_id,status,quota,quota_used,ip_whitelist,rate_limit_5h,usage_5h,usage_1d,usage_7d,window_5h_start,window_1d_start) VALUES($1,$2,'Synthetic key',$3,'disabled',20,1.25,'[]',1.5,0.25,9,7,NOW()-INTERVAL '1 hour',NOW()-INTERVAL '26 hours') RETURNING id",
        &[&owner,&synthetic,&group_id],
    ).await.unwrap().get(0);
    let owner_token = signed_token(owner, &email, "user", version);
    let other_token = signed_token(other, &other_email, "user", other_version);
    let path = format!("/api/v1/keys/{key_id}");
    let (status, body) = get_in_language(&path, &owner_token, "zh-CN").await;
    let (other_status, other_body) = get(&path, &other_token).await;
    let (bad_status, bad_body) = get("/api/v1/keys/not-an-id", &owner_token).await;
    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&key_id],
    )
    .await
    .unwrap();
    let (deleted_status, deleted_body) = get(&path, &owner_token).await;
    f.db.execute("DELETE FROM public.api_keys WHERE id=$1", &[&key_id])
        .await
        .unwrap();
    f.db.execute("DELETE FROM public.groups WHERE id=$1", &[&group_id])
        .await
        .unwrap();
    f.cleanup().await;
    assert_eq!(status, StatusCode::OK);
    let d = &body["data"];
    assert_eq!(body["code"], 0);
    assert_eq!(d["id"], key_id);
    assert_eq!(d["user_id"], owner);
    assert!(d["key"].as_str() == Some(&synthetic));
    assert_eq!(d["name"], "Synthetic key");
    assert_eq!(d["status"], "disabled");
    assert_eq!(d["ip_whitelist"], serde_json::json!([]));
    assert_eq!(d["ip_blacklist"], serde_json::Value::Null);
    assert_eq!(d["quota"], 20.0);
    assert_eq!(d["quota_used"], 1.25);
    assert_eq!(d["rate_limit_5h"], 1.5);
    assert_eq!(d["usage_5h"], 0.25);
    assert_eq!(d["usage_1d"], 0.0);
    assert_eq!(d["usage_7d"], 0.0);
    assert!(d["reset_5h_at"].as_str().is_some_and(|t| t.ends_with('Z')));
    assert!(d["window_1d_start"].is_string());
    assert!(d.get("reset_1d_at").is_none());
    assert!(d.get("reset_7d_at").is_none());
    assert_eq!(d["group"]["name"], "Translated group");
    assert!(d["group"].get("i18n").is_none());
    assert_eq!(d["user"]["id"], owner);
    assert!(d["user"].get("password_hash").is_none());
    assert!(d["user"].get("identities").is_none());
    assert_eq!(other_status, StatusCode::NOT_FOUND);
    assert_eq!(deleted_status, StatusCode::NOT_FOUND);
    assert_eq!(other_body, deleted_body);
    assert!(!other_body.to_string().contains(&synthetic));
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_body["message"], "Invalid key ID");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_list_pages_the_current_users_keys_with_stable_sort_and_recent_ip() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let groups: Vec<i64> = f.db.query(
        "INSERT INTO public.groups(name) VALUES($1::text || '-A'),($1::text || '-Z') RETURNING id",
        &[&f.prefix],
    ).await.unwrap().iter().map(|r| r.get(0)).collect();
    let keys = f.db.query(
        "INSERT INTO public.api_keys(user_id,key,name,group_id,status,deleted_at) VALUES ($1,$3::text||'-alpha','Alpha% label',$4,'active',NULL),($1,$3::text||'-beta','Beta',$5,'disabled',NULL),($1,$3::text||'-gamma','Gamma',NULL,'active',NULL),($2,$3::text||'-foreign','Foreign',$4,'active',NULL),($1,$3::text||'-deleted','Deleted',$4,'active',NOW()) RETURNING id,name",
        &[&owner,&other,&f.prefix,&groups[0],&groups[1]],
    ).await.unwrap();
    let ids: std::collections::BTreeMap<_, i64> = keys
        .iter()
        .map(|r| (r.get::<_, String>(1), r.get(0)))
        .collect();
    let key = ids["Alpha% label"];
    let account: i64 = f.db.query_one(
        "INSERT INTO public.accounts(name,platform,type) VALUES($1,'openai','apikey') RETURNING id",
        &[&f.prefix],
    ).await.unwrap().get(0);
    f.db.execute(
        "INSERT INTO public.usage_logs (user_id,api_key_id,account_id,model,ip_address,created_at) VALUES ($1,$2,$3,'test','192.0.2.1',NOW()),($1,$2,$3,'test','192.0.2.2',NOW()),($1,$2,$3,'test','',NOW()+INTERVAL '1 minute')",
        &[&owner,&key,&account],
    ).await.unwrap();
    let token = signed_token(owner, &email, "user", version);
    let (status, asc) = get("/api/v1/keys?sort_by=group&sort_order=ASC&limit=2", &token).await;
    let (_, desc) = get(
        "/api/v1/keys?sort_by=group&sort_order=desc&page=2&page_size=1",
        &token,
    )
    .await;
    let (_, match_literal) = get("/api/v1/keys?search=ALPHA%25&status=active", &token).await;
    let (_, ungrouped) = get("/api/v1/keys?group_id=0&status=active", &token).await;
    let (_, empty) = get("/api/v1/keys?page=9000&page_size=2&search=missing", &token).await;
    f.db.execute(
        "DELETE FROM public.usage_logs WHERE account_id=$1",
        &[&account],
    )
    .await
    .unwrap();
    f.db.execute("DELETE FROM public.accounts WHERE id=$1", &[&account])
        .await
        .unwrap();
    f.db.execute(
        "DELETE FROM public.api_keys WHERE user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();
    f.cleanup().await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(asc["data"]["total"], 3);
    assert_eq!(asc["data"]["page_size"], 2);
    assert_eq!(asc["data"]["pages"], 2);
    assert_eq!(asc["data"]["items"][0]["id"], key);
    assert_eq!(asc["data"]["items"][0]["last_used_ip"], "192.0.2.2");
    assert!(asc["data"]["items"][0].get("user").is_none());
    assert_eq!(asc["data"]["items"][1]["id"], ids["Beta"]);
    assert_eq!(desc["data"]["items"][0]["id"], key);
    assert_eq!(match_literal["data"]["total"], 1);
    assert_eq!(match_literal["data"]["items"][0]["id"], key);
    assert_eq!(ungrouped["data"]["items"][0]["id"], ids["Gamma"]);
    assert_eq!(
        empty["data"],
        serde_json::json!({"items":[],"total":0,"page":9000,"page_size":2,"pages":1})
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_delete_atomically_tombstones_and_records_audit() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, other_email, other_version) = f.user("user").await;
    let secret = format!("synthetic-{}", f.prefix);
    let key: i64 = f.db.query_one("INSERT INTO public.api_keys(user_id,key,name) VALUES($1,$2,'Synthetic delete') RETURNING id", &[&owner,&secret]).await.unwrap().get(0);
    let path = format!("/api/v1/keys/{key}");
    let token = signed_token(owner, &email, "user", version);
    let foreign_token = signed_token(other, &other_email, "user", other_version);
    let (foreign, _) = panel_request(axum::http::Method::DELETE, &path, &foreign_token, "").await;
    let (status, body) = panel_request(axum::http::Method::DELETE, &path, &token, "").await;
    let (again, _) = panel_request(axum::http::Method::DELETE, &path, &token, "").await;
    let row =
        f.db.query_one(
            "SELECT key, deleted_at IS NOT NULL FROM public.api_keys WHERE id=$1",
            &[&key],
        )
        .await
        .unwrap();
    let tombstone: String = row.get(0);
    let marker: bool = row.get(1);
    let audit = f.db.query("SELECT action,method,path,auth_method,status_code,extra->'params'->>'id',credential_masked,request_body FROM public.audit_logs WHERE actor_user_id=$1 ORDER BY id", &[&owner]).await.unwrap();
    let enqueued: i64 = f.db.query_one("SELECT count(*) FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap().get(0);
    f.db.execute("DELETE FROM public.api_keys WHERE id=$1", &[&key])
        .await
        .unwrap();
    f.db.execute("DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key IN (encode(sha256(convert_to($1,'UTF8')),'hex'),encode(sha256(convert_to($2,'UTF8')),'hex'))", &[&secret,&tombstone]).await.unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!({"code":0,"message":"success","data":{"message":"API key deleted successfully"}})
    );
    assert_eq!(foreign, StatusCode::NOT_FOUND);
    assert_eq!(again, StatusCode::NOT_FOUND);
    assert!(marker);
    assert!(tombstone.starts_with(&format!("__deleted__{key}__")));
    assert!(secret != tombstone);
    assert_eq!(enqueued, 1);
    assert_eq!(audit.len(), 1);
    let row = &audit[0];
    assert_eq!(row.get::<_, String>(0), "keys.delete");
    assert_eq!(row.get::<_, String>(1), "DELETE");
    assert_eq!(row.get::<_, String>(2), "/api/v1/keys/:id");
    assert_eq!(row.get::<_, String>(3), "jwt");
    assert_eq!(row.get::<_, i32>(4), 200);
    assert_eq!(row.get::<_, String>(5), key.to_string());
    assert_eq!(row.get::<_, String>(6), "");
    assert_eq!(row.get::<_, String>(7), "");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_delete_rolls_back_when_audit_is_unavailable() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let secret = format!("synthetic-{}", f.prefix);
    let key: i64 = f.db.query_one("INSERT INTO public.api_keys(user_id,key,name) VALUES($1,$2,'Synthetic rollback') RETURNING id", &[&owner,&secret]).await.unwrap().get(0);
    let path = format!("/api/v1/keys/{key}");
    let token = signed_token(owner, &email, "user", version);
    let tx = f.db.transaction().await.unwrap();
    // Deny the audit insert on a separate connection without changing schema.
    // The application must time out, not report success or commit revocation.
    tx.batch_execute("LOCK TABLE public.audit_logs IN ACCESS EXCLUSIVE MODE NOWAIT")
        .await
        .unwrap();
    let (status, _) = panel_request(axum::http::Method::DELETE, &path, &token, "").await;
    tx.rollback().await.unwrap();
    let row =
        f.db.query_one(
            "SELECT key, deleted_at IS NULL FROM public.api_keys WHERE id=$1",
            &[&key],
        )
        .await
        .unwrap();
    let stored: String = row.get(0);
    let still_live: bool = row.get(1);
    let audit_count: i64 =
        f.db.query_one(
            "SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1",
            &[&owner],
        )
        .await
        .unwrap()
        .get(0);
    let enqueued: i64 = f.db.query_one("SELECT count(*) FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap().get(0);
    f.db.execute("DELETE FROM public.api_keys WHERE id=$1", &[&key])
        .await
        .unwrap();
    f.db.execute("DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key IN (encode(sha256(convert_to($1,'UTF8')),'hex'),encode(sha256(convert_to($2,'UTF8')),'hex'))", &[&secret,&stored]).await.unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=$1",
        &[&owner],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(still_live);
    assert!(stored == secret);
    assert_eq!(audit_count, 0);
    assert_eq!(enqueued, 0);
}

async fn post_key(token: &str, payload: serde_json::Value) -> (StatusCode, serde_json::Value) {
    post_json("/api/v1/keys", token, payload).await
}

async fn post_json(
    path: &str,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    json_request("POST", path, token, payload).await
}

async fn json_request(
    method: &str,
    path: &str,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    router_json_request(
        application(panel_config()).unwrap(),
        method,
        path,
        token,
        payload,
    )
    .await
}

async fn router_json_request(
    router: axum::Router,
    method: &str,
    path: &str,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .oneshot(request.body(Body::from(payload.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn profile_write_preserves_unspecified_fields_and_updates_avatar_atomically() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let avatar_url = "https://example.invalid/avatar.png";
    let update = json_request("PUT", "/api/v1/user", &token, serde_json::json!({
        "username":"new name", "avatar_url":format!(" {avatar_url} "), "balance_notify_enabled":true,
        "balance_notify_threshold":4.75,"user_id":other,"balance":999,"role":"admin"
    })).await;
    let invalid = json_request(
        "PUT",
        "/api/v1/user",
        &token,
        serde_json::json!({
            "username":"must roll back", "avatar_url":"javascript:alert(1)"
        }),
    )
    .await;
    let persisted = get("/api/v1/user/profile", &token).await;
    let clear = json_request(
        "PUT",
        "/api/v1/user",
        &token,
        serde_json::json!({
            "username":null,"avatar_url":"  ","balance_notify_threshold":0
        }),
    )
    .await;
    let avatar_rows: i64 =
        f.db.query_one(
            "SELECT count(*) FROM public.user_avatars WHERE user_id=$1",
            &[&owner],
        )
        .await
        .unwrap()
        .get(0);
    let other_name: String =
        f.db.query_one("SELECT username FROM public.users WHERE id=$1", &[&other])
            .await
            .unwrap()
            .get(0);
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=$1 AND action='user.update'",
        &[&owner],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(update.0, StatusCode::OK, "{}", update.1);
    assert_eq!(update.1["data"]["username"], "new name");
    assert_eq!(update.1["data"]["email"], email);
    assert_eq!(update.1["data"]["role"], "user");
    assert_eq!(update.1["data"]["balance"], 12.5);
    assert_eq!(update.1["data"]["avatar_url"], avatar_url);
    assert_eq!(update.1["data"]["balance_notify_enabled"], true);
    assert_eq!(update.1["data"]["balance_notify_threshold"], 4.75);
    assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.1["reason"], "AVATAR_INVALID");
    assert_eq!(persisted.1, update.1);
    assert_eq!(clear.0, StatusCode::OK);
    assert_eq!(clear.1["data"]["username"], "new name");
    assert_eq!(clear.1["data"]["balance_notify_enabled"], true);
    assert!(clear.1["data"]["balance_notify_threshold"].is_null());
    assert!(clear.1["data"].get("avatar_url").is_none());
    assert_eq!(avatar_rows, 0);
    assert_eq!(other_name, "panel-user-1");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn profile_write_compresses_inline_avatar_and_rolls_back_identity_conflict() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, other_email, other_version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let other_token = signed_token(other, &other_email, "user", other_version);
    // A deterministic textured PNG crosses the inline compression threshold.
    let mut seed = 13u32;
    let source = image::RgbImage::from_fn(112, 112, |_, _| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let color = seed.to_be_bytes();
        image::Rgb([color[0], color[1], color[2]])
    });
    let mut png = std::io::Cursor::new(Vec::new());
    source.write_to(&mut png, image::ImageFormat::Png).unwrap();
    assert!((20 * 1024 + 1..=100 * 1024).contains(&png.get_ref().len()));
    let put = |token, payload| json_request("PUT", "/api/v1/user", token, payload);
    let written = put(&token,serde_json::json!({"avatar_url":format!("data:image/png;base64,{}", STANDARD.encode(png.get_ref()))})).await;
    let avatar = f.db.query_opt("SELECT storage_provider,content_type,byte_size,sha256 FROM public.user_avatars WHERE user_id=$1", &[&owner]).await.unwrap();
    let identity = f.db.query_opt("SELECT user_id,metadata->>'source' FROM public.auth_identities WHERE provider_subject=$1", &[&email]).await.unwrap();
    f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject) VALUES($1,'email','email',$2)", &[&owner,&other_email]).await.unwrap();
    let denied = put(&other_token,serde_json::json!({"username":"rolled back","avatar_url":"https://example.invalid/rolled-back"})).await;
    let other_row = f.db.query_one("SELECT username, (SELECT count(*) FROM public.user_avatars WHERE user_id=$1) FROM public.users WHERE id=$1", &[&other]).await.unwrap();
    let count: i64 = f.db.query_one("SELECT count(*) FROM public.audit_logs WHERE actor_user_id IN ($1,$2) AND action='user.update'", &[&owner,&other]).await.unwrap().get(0);
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id IN ($1,$2) AND action='user.update'",
        &[&owner, &other],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(written.0, StatusCode::OK, "{}", written.1);
    let url = written.1["data"]["avatar_url"].as_str().unwrap();
    let jpeg = STANDARD
        .decode(url.strip_prefix("data:image/jpeg;base64,").unwrap())
        .unwrap();
    assert!(!jpeg.is_empty() && jpeg.len() <= 20 * 1024);
    let avatar = avatar.unwrap();
    assert_eq!(avatar.get::<_, String>(0), "inline");
    assert_eq!(avatar.get::<_, String>(1), "image/jpeg");
    assert_eq!(avatar.get::<_, i32>(2) as usize, jpeg.len());
    assert_eq!(
        avatar.get::<_, String>(3),
        format!("{:x}", Sha256::digest(&jpeg))
    );
    let identity = identity.unwrap();
    assert_eq!(identity.get::<_, i64>(0), owner);
    assert_eq!(identity.get::<_, String>(1), "user_repo_update");
    assert_eq!(denied.0, StatusCode::CONFLICT);
    assert_eq!(denied.1["reason"], "AUTH_IDENTITY_OWNERSHIP_CONFLICT");
    assert_eq!(other_row.get::<_, String>(0), "panel-user-1");
    assert_eq!(other_row.get::<_, i64>(1), 0);
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn password_change_revokes_existing_access_and_refresh_tokens() {
    let mut f = Fixture::new().await;
    let (id, email, _) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let old = "synthetic-original-password";
    let new = "synthetic-replacement-password";
    let hash = worker.hash(old.as_bytes()).await.unwrap();
    f.db.execute(
        "UPDATE public.users SET password_hash=$2 WHERE id=$1",
        &[&id, &hash.expose_hash()],
    )
    .await
    .unwrap();
    let router = application(panel_config()).unwrap();
    let login = |password| {
        router_json_request(
            router.clone(),
            "POST",
            "/api/v1/auth/login",
            "",
            serde_json::json!({"email":email,"password":password}),
        )
    };
    let initial = login(old).await;
    assert_eq!(initial.0, StatusCode::OK);
    let token = initial.1["data"]["access_token"].as_str().unwrap();
    let refresh_token = initial.1["data"]["refresh_token"].as_str().unwrap();
    let change = |old_password, new_password| {
        router_json_request(
            router.clone(),
            "PUT",
            "/api/v1/user/password",
            token,
            serde_json::json!({"old_password":old_password,"new_password":new_password,"user_id":other}),
        )
    };
    let wrong = change("wrong-password", new).await;
    let short = change(old, "short").await;
    let changed = change(old, new).await;
    let access = panel_router_request(
        router.clone(),
        axum::http::Method::GET,
        "/api/v1/auth/me",
        token,
        "",
    )
    .await;
    let refresh = router_json_request(
        router.clone(),
        "POST",
        "/api/v1/auth/refresh",
        "",
        serde_json::json!({"refresh_token":refresh_token}),
    )
    .await;
    let old_login = login(old).await;
    let new_login = login(new).await;
    let persisted =
        f.db.query_one(
            "SELECT password_hash,username,balance::text FROM public.users WHERE id=$1",
            &[&id],
        )
        .await
        .unwrap();
    let other_hash: String =
        f.db.query_one(
            "SELECT password_hash FROM public.users WHERE id=$1",
            &[&other],
        )
        .await
        .unwrap()
        .get(0);
    let audit =
        f.db.query_one(
            "SELECT count(*),coalesce(bool_and(request_body='' AND credential_masked=''),false)
         FROM public.audit_logs WHERE actor_user_id=$1 AND action='user.password.update'",
            &[&id],
        )
        .await
        .unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=$1 AND action='user.password.update'",
        &[&id],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(changed.0, StatusCode::OK);
    assert_eq!(
        changed.1["data"]["message"],
        "Password changed successfully"
    );
    assert_eq!(wrong.0, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.1["reason"], "PASSWORD_INCORRECT");
    assert_eq!(short.0, StatusCode::BAD_REQUEST);
    assert_eq!(access.0, StatusCode::UNAUTHORIZED);
    assert_eq!(access.1["code"], "TOKEN_REVOKED");
    assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh.1["reason"], "TOKEN_REVOKED");
    assert_eq!(old_login.0, StatusCode::UNAUTHORIZED);
    assert_eq!(new_login.0, StatusCode::OK);
    assert_eq!(persisted.get::<_, String>(1), "panel-user-0");
    assert_eq!(persisted.get::<_, String>(2).parse::<f64>().unwrap(), 12.5);
    assert!(
        worker
            .verify(new.as_bytes(), persisted.get(0))
            .await
            .unwrap()
    );
    assert_eq!(audit.get::<_, i64>(0), 1);
    assert!(audit.get::<_, bool>(1));
    assert!(other_hash == "synthetic-password-1");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn password_change_compare_and_swap_allows_one_concurrent_writer() {
    use sub2api_store::profile::ProfileError;

    let mut f = Fixture::new().await;
    let (id, _, _) = f.user("user").await;
    let store = LocalStore::new_local(pg(), StoreLimits::default()).unwrap();
    let original = store.identity_by_id(id).await.unwrap();
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let first_hash = worker.hash(b"synthetic-first-password").await.unwrap();
    let second_hash = worker.hash(b"synthetic-second-password").await.unwrap();
    let (first, second) = tokio::join!(
        store.change_password(&original, first_hash.expose_hash()),
        store.change_password(&original, second_hash.expose_hash()),
    );
    let current = store.identity_by_id(id).await.unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=$1 AND action='user.password.update'",
        &[&id],
    )
    .await
    .unwrap();
    f.cleanup().await;
    if first.is_ok() {
        assert!(matches!(second, Err(ProfileError::CredentialsChanged)));
        assert!(current.password_hash.expose_secret() == first_hash.expose_hash());
    } else {
        assert!(matches!(first, Err(ProfileError::CredentialsChanged)));
        assert!(second.is_ok());
        assert!(current.password_hash.expose_secret() == second_hash.expose_hash());
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn platform_quota_read_is_owner_scoped_and_expires_each_window_in_the_view() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let (empty, empty_email, empty_version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let empty_token = signed_token(empty, &empty_email, "user", empty_version);
    f.db.execute(
        "INSERT INTO public.user_platform_quotas(user_id,platform,daily_limit_usd,weekly_limit_usd,monthly_limit_usd,daily_usage_usd,weekly_usage_usd,monthly_usage_usd,daily_window_start,weekly_window_start,monthly_window_start,deleted_at)
         VALUES ($1,'openai',0,NULL,50,3,4,5,now()-interval '2 days',now()+interval '1 day',now()-interval '29 days',NULL),
                ($1,'anthropic',NULL,25,100,2,6,8,NULL,now()-interval '9 days',now()-interval '31 days',NULL),
                ($1,'gemini',10,NULL,NULL,0,0,0,NULL,NULL,NULL,now()),
                ($2,'antigravity',20,NULL,NULL,0,0,0,NULL,NULL,NULL,NULL)",
        &[&owner,&other],
    ).await.unwrap();
    let config = RuntimeConfig {
        timezone: "Pacific/Honolulu".into(),
        ..panel_config()
    };
    let path = "/api/v1/user/platform-quotas";
    let read = |path, token| {
        panel_request_with_config(config.clone(), axum::http::Method::GET, path, token, "")
    };
    let filtered_path = format!("{path}?user_id={other}&timezone=UTC");
    let result = read(&filtered_path, &token).await;
    let empty_result = read(path, &empty_token).await;
    let unchanged: bool = f.db.query_one(
        "SELECT daily_usage_usd=3 AND weekly_usage_usd=4 AND monthly_usage_usd=5 AND daily_window_start IS NOT NULL
         FROM public.user_platform_quotas WHERE user_id=$1 AND platform='openai'", &[&owner],
    ).await.unwrap().get(0);
    f.cleanup().await;
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(empty_result.0, StatusCode::OK);
    assert_eq!(
        empty_result.1["data"]["platform_quotas"],
        serde_json::json!([])
    );
    let rows = result.1["data"]["platform_quotas"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let openai = rows.iter().find(|row| row["platform"] == "openai").unwrap();
    let anthropic = rows
        .iter()
        .find(|row| row["platform"] == "anthropic")
        .unwrap();
    assert_eq!(openai["daily_usage_usd"], 0.0);
    assert_eq!(openai["daily_limit_usd"], 0.0);
    assert!(openai["daily_window_resets_at"].is_null());
    assert_eq!(openai["weekly_usage_usd"], 4.0);
    assert!(openai["weekly_limit_usd"].is_null());
    assert!(
        openai["weekly_window_resets_at"]
            .as_str()
            .unwrap()
            .ends_with("T00:00:00-10:00")
    );
    assert_eq!(openai["monthly_usage_usd"], 5.0);
    assert_eq!(openai["monthly_limit_usd"], 50.0);
    assert!(openai["monthly_window_resets_at"].is_string());
    assert!(openai.get("monthly_window_start").is_none());
    assert!(openai.get("user_id").is_none());
    assert_eq!(anthropic["daily_usage_usd"], 2.0);
    assert!(anthropic["daily_window_resets_at"].is_null());
    assert_eq!(anthropic["weekly_usage_usd"], 0.0);
    assert!(anthropic["weekly_window_resets_at"].is_null());
    assert_eq!(anthropic["monthly_usage_usd"], 0.0);
    assert!(anthropic["monthly_window_resets_at"].is_null());
    assert!(unchanged);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn totp_reads_use_stored_enrollment_and_admin_verification_rule() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let user = signed_token(id, &email, "user", version);
    let (admin_id, email, version) = f.user("admin").await;
    let admin = signed_token(admin_id, &email, "admin", version);
    f.db.execute(
        "UPDATE public.users SET totp_enabled=true,totp_enabled_at=to_timestamp(1700000000.987654),totp_secret_encrypted='synthetic-hidden-totp' WHERE id=$1",
        &[&id],
    ).await.unwrap();
    let keys = vec!["totp_enabled", "email_verify_enabled"];
    let before =
        f.db.query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&keys],
        )
        .await
        .unwrap();
    let set = "INSERT INTO public.settings(key,value) VALUES('totp_enabled',$1),('email_verify_enabled',$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value";
    f.db.execute(set, &[&"true", &"true"]).await.unwrap();
    let status_path = "/api/v1/user/totp/status";
    let method_path = "/api/v1/user/totp/verification-method";
    let enrolled = get(status_path, &user).await;
    let unenrolled = get(status_path, &admin).await;
    let email_method = get(method_path, &user).await;
    let admin_method = get(method_path, &admin).await;
    f.db.execute(set, &[&"false", &"false"]).await.unwrap();
    let feature_off = get(status_path, &user).await;
    let password_method = get(method_path, &user).await;
    f.db.execute("DELETE FROM public.settings WHERE key=ANY($1)", &[&keys])
        .await
        .unwrap();
    for row in before {
        let key: &str = row.get(0);
        let value: &str = row.get(1);
        let updated_at: SystemTime = row.get(2);
        f.db.execute(
            "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
            &[&key, &value, &updated_at],
        )
        .await
        .unwrap();
    }
    f.cleanup().await;
    for (actual, data) in [
        (
            enrolled,
            serde_json::json!({"enabled":true,"enabled_at":1700000000,"feature_enabled":true}),
        ),
        (
            unenrolled,
            serde_json::json!({"enabled":false,"feature_enabled":true}),
        ),
        (
            feature_off,
            serde_json::json!({"enabled":true,"enabled_at":1700000000,"feature_enabled":false}),
        ),
        (email_method, serde_json::json!({"method":"email"})),
        (admin_method, serde_json::json!({"method":"password"})),
        (password_method, serde_json::json!({"method":"password"})),
    ] {
        assert_eq!(
            actual,
            (
                StatusCode::OK,
                serde_json::json!({"code":0,"message":"success","data":data})
            )
        );
    }
}

fn synthetic_totp_code() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = ring::hmac::Key::new(
        ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        b"12345678901234567890",
    );
    let code_at = |step: u64| {
        let tag = ring::hmac::sign(&key, &step.to_be_bytes());
        let bytes = tag.as_ref();
        let i = usize::from(bytes[19] & 15);
        let digest = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap());
        format!("{:06}", (digest & 0x7fff_ffff) % 1_000_000)
    };
    code_at(now / 30)
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn totp_login_requires_a_challenge_before_issuing_tokens() {
    let mut fixture = Fixture::new().await;
    let (id, email, _) = fixture.user("user").await;
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let password = "synthetic-totp-login-password";
    let hash = worker.hash(password.as_bytes()).await.unwrap();
    // Go AES-256-GCM fixture using the RFC 6238 synthetic SHA-1 secret.
    let encrypted =
        "AAAAAAAAAAAAAAAAs/elvRvCx7HeFnhbYMT/AJa7vDZ/ZOnti2Hdqc9BUWS0cfOsgFDYJQQpj1fQiHvk";
    fixture.db.execute(
        "UPDATE public.users SET password_hash=$2,totp_enabled=true,totp_secret_encrypted=$3 WHERE id=$1",
        &[&id, &hash.expose_hash(), &encrypted],
    ).await.unwrap();
    let setting = "totp_enabled";
    let before = fixture
        .db
        .query_opt(
            "SELECT value,updated_at FROM public.settings WHERE key=$1",
            &[&setting],
        )
        .await
        .unwrap();
    let set = "INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value";
    fixture
        .db
        .execute(set, &[&setting, &"false"])
        .await
        .unwrap();
    let mut config = panel_config();
    config.panel.as_mut().unwrap().totp_encryption_key = Some("42".repeat(32));
    let router = application(config).unwrap();
    let request = |path, data| router_json_request(router.clone(), "POST", path, "", data);
    let credentials = serde_json::json!({"email":email,"password":password});
    let prior = request("/api/v1/auth/login", credentials.clone()).await;
    let activity_sql = "SELECT last_login_at,last_active_at FROM public.users WHERE id=$1";
    let identity_sql = "SELECT user_id,metadata->>'source' FROM public.auth_identities WHERE provider_type='email' AND provider_key='email' AND provider_subject=$1";
    let after_password = fixture.db.query_one(activity_sql, &[&id]).await.unwrap();
    let password_identity = fixture.db.query_opt(identity_sql, &[&email]).await.unwrap();
    fixture
        .db
        .execute(
            "UPDATE public.users SET last_login_at=NULL,last_active_at=NULL WHERE id=$1",
            &[&id],
        )
        .await
        .unwrap();
    fixture
        .db
        .execute(
            "DELETE FROM public.auth_identities WHERE user_id=$1 AND provider_type='email'",
            &[&id],
        )
        .await
        .unwrap();
    fixture.db.execute(set, &[&setting, &"true"]).await.unwrap();
    let stale_refresh = request(
        "/api/v1/auth/refresh",
        serde_json::json!({"refresh_token":prior.1["data"]["refresh_token"]}),
    )
    .await;
    let challenge = request("/api/v1/auth/login", credentials).await;
    let unknown = request(
        "/api/v1/auth/login/2fa",
        serde_json::json!({"temp_token":"synthetic-unknown-token","totp_code":"123456"}),
    )
    .await;
    let code = synthetic_totp_code();
    let good = |token: &str| serde_json::json!({"temp_token":token,"totp_code":code});
    let token = challenge.1["data"]["temp_token"]
        .as_str()
        .unwrap_or_default();
    let path = "/api/v1/auth/login/2fa";
    let wrong = request(
        path,
        serde_json::json!({"temp_token":token,"totp_code":"xxxxxx"}),
    )
    .await;
    let before_totp = fixture.db.query_one(activity_sql, &[&id]).await.unwrap();
    let identity_before_totp = fixture.db.query_opt(identity_sql, &[&email]).await.unwrap();
    let first = request(path, good(token));
    let second = request(path, good(token));
    let (one, two) = tokio::join!(first, second);
    let (winner, loser) = if one.0 == StatusCode::OK {
        (one, two)
    } else {
        (two, one)
    };
    let after_totp = fixture.db.query_one(activity_sql, &[&id]).await.unwrap();
    let totp_identity = fixture.db.query_opt(identity_sql, &[&email]).await.unwrap();
    let refresh = request(
        "/api/v1/auth/refresh",
        serde_json::json!({"refresh_token":winner.1["data"]["refresh_token"]}),
    )
    .await;
    let after_refresh = fixture.db.query_one(activity_sql, &[&id]).await.unwrap();
    let replay = request(path, good(token)).await;
    if let Some(row) = before {
        let value: &str = row.get(0);
        let updated_at: SystemTime = row.get(1);
        fixture
            .db
            .execute(
                "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
                &[&setting, &value, &updated_at],
            )
            .await
            .unwrap();
    } else {
        fixture
            .db
            .execute("DELETE FROM public.settings WHERE key=$1", &[&setting])
            .await
            .unwrap();
    }
    fixture.cleanup().await;
    assert_eq!(prior.0, StatusCode::OK);
    assert_eq!(wrong.1["reason"], "TOTP_INVALID_CODE");
    assert!(identity_before_totp.is_none());
    assert!(before_totp.get::<_, Option<SystemTime>>(0).is_none());
    assert!(before_totp.get::<_, Option<SystemTime>>(1).is_none());
    for column in 0..2 {
        assert_eq!(
            after_refresh.get::<_, Option<SystemTime>>(column),
            after_totp.get::<_, Option<SystemTime>>(column)
        );
    }
    for (activity, identity) in [
        (after_password, password_identity),
        (after_totp, totp_identity),
    ] {
        let login: Option<SystemTime> = activity.get(0);
        assert!(
            login.is_some(),
            "successful login should record its timestamp"
        );
        assert_eq!(activity.get::<_, Option<SystemTime>>(1), login);
        let row = identity.expect("successful login should backfill its email identity");
        assert_eq!(row.get::<_, i64>(0), id);
        assert_eq!(row.get::<_, &str>(1), "auth_service_login_backfill");
    }
    assert_eq!(stale_refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(stale_refresh.1["reason"], "TOKEN_REVOKED");
    assert_eq!(unknown.0, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.1["message"], "Invalid or expired 2FA session");
    assert_eq!(challenge.0, StatusCode::OK);
    assert_eq!(challenge.1["data"]["requires_2fa"], true);
    assert!(challenge.1["data"]["temp_token"].is_string());
    assert!(challenge.1["data"].get("access_token").is_none());
    assert!(challenge.1["data"].get("refresh_token").is_none());
    assert_eq!(winner.0, StatusCode::OK);
    assert!(winner.1["data"]["access_token"].is_string());
    assert!(winner.1["data"]["refresh_token"].is_string());
    assert_eq!(winner.1["data"]["user"]["id"], id);
    assert_eq!(loser.0, StatusCode::BAD_REQUEST);
    assert_eq!(replay.0, StatusCode::BAD_REQUEST);
    assert_eq!(refresh.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn totp_enrollment_persists_only_after_the_owner_confirms() {
    let mut fixture = Fixture::new().await;
    let (id, email, _) = fixture.user("admin").await;
    let (other_id, other_email, other_version) = fixture.user("user").await;
    let other = signed_token(other_id, &other_email, "user", other_version);
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let password = "synthetic-totp-enrollment-password";
    let hash = worker.hash(password.as_bytes()).await.unwrap();
    fixture
        .db
        .execute(
            "UPDATE public.users SET password_hash=$2 WHERE id=$1",
            &[&id, &hash.expose_hash()],
        )
        .await
        .unwrap();
    let token = signed_token(
        id,
        &email,
        "admin",
        derived_token_version(&email, hash.expose_hash(), 0),
    );
    let key = "totp_enabled";
    let before = fixture
        .db
        .query_opt(
            "SELECT value,updated_at FROM public.settings WHERE key=$1",
            &[&key],
        )
        .await
        .unwrap();
    fixture.db.execute("INSERT INTO public.settings(key,value) VALUES($1,'true') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&key]).await.unwrap();
    let mut config = panel_config();
    config.panel.as_mut().unwrap().totp_encryption_key = Some("42".repeat(32));
    let router = application(config).unwrap();
    let post = |path, token, body| router_json_request(router.clone(), "POST", path, token, body);
    let setup_path = "/api/v1/user/totp/setup";
    let enable_path = "/api/v1/user/totp/enable";
    let wrong = post(setup_path, &token, serde_json::json!({"password":"wrong"})).await;
    let setup = post(setup_path, &token, serde_json::json!({"password":password})).await;
    let data = &setup.1["data"];
    let setup_token = data["setup_token"].as_str().unwrap_or_default();
    let secret = data["secret"].as_str().unwrap_or_default();
    let mut decoded = Vec::new();
    let mut buffer = 0u16;
    let mut bits = 0;
    for character in secret.bytes() {
        let value = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|letter| *letter == character)
            .unwrap_or_default();
        buffer = (buffer << 5) | value as u16;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            decoded.push((buffer >> bits) as u8);
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key_mac = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &decoded);
    let tag = ring::hmac::sign(&key_mac, &(now / 30).to_be_bytes());
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[19] & 15);
    let digest = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let code = format!("{:06}", (digest & 0x7fff_ffff) % 1_000_000);
    let confirmation = serde_json::json!({"setup_token":setup_token,"totp_code":code});
    let foreign = post(enable_path, &other, confirmation.clone()).await;
    let wrong_otp = post(
        enable_path,
        &token,
        serde_json::json!({"setup_token":setup_token,"totp_code":"xxxxxx"}),
    )
    .await;
    let read =
        "SELECT totp_enabled,totp_enabled_at,totp_secret_encrypted FROM public.users WHERE id=$1";
    let pending = fixture.db.query_one(read, &[&id]).await.unwrap();
    let (one, two) = tokio::join!(
        post(enable_path, &token, confirmation.clone()),
        post(enable_path, &token, confirmation)
    );
    let stored = fixture.db.query_one(read, &[&id]).await.unwrap();
    let other_stored = fixture.db.query_one(read, &[&other_id]).await.unwrap();
    let login = post(
        "/api/v1/auth/login",
        "",
        serde_json::json!({"email":email,"password":password}),
    )
    .await;
    let complete = post(
        "/api/v1/auth/login/2fa",
        "",
        serde_json::json!({"temp_token":login.1["data"]["temp_token"],"totp_code":code}),
    )
    .await;
    let pending_login = post(
        "/api/v1/auth/login",
        "",
        serde_json::json!({"email":email,"password":password}),
    )
    .await;
    let disable_path = "/api/v1/user/totp/disable";
    let wrong_disable = post(
        disable_path,
        &token,
        serde_json::json!({"password":"wrong"}),
    )
    .await;
    let still_enabled = fixture
        .db
        .query_one(read, &[&id])
        .await
        .unwrap()
        .get::<_, bool>(0);
    let disable_body = serde_json::json!({"password":password});
    let (disable_a, disable_b) = tokio::join!(
        post(disable_path, &token, disable_body.clone()),
        post(disable_path, &token, disable_body),
    );
    let cleared = fixture.db.query_one(read, &[&id]).await.unwrap();
    let status = router_json_request(
        router.clone(),
        "GET",
        "/api/v1/user/totp/status",
        &token,
        serde_json::Value::Null,
    )
    .await;
    let password_login = post(
        "/api/v1/auth/login",
        "",
        serde_json::json!({"email":email,"password":password}),
    )
    .await;
    let rejected_challenge = post(
        "/api/v1/auth/login/2fa",
        "",
        serde_json::json!({"temp_token":pending_login.1["data"]["temp_token"],"totp_code":code}),
    )
    .await;
    let disable_again = post(
        disable_path,
        &token,
        serde_json::json!({"password":password}),
    )
    .await;
    let disable_audit: i64 = fixture.db.query_one(
        "SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND method='POST'
           AND action='user.totp.disable.create' AND status_code=200 AND request_body='' AND credential_masked=''",
        &[&id],
    ).await.unwrap().get(0);
    let audit = fixture.db.query_one(
        "SELECT count(*),COALESCE(bool_and(request_body='' AND credential_masked=''),false)
         FROM public.audit_logs WHERE actor_user_id=$1 AND method='POST' AND action='user.totp.enable.create' AND status_code=200",
        &[&id],
    ).await.unwrap();
    fixture
        .db
        .execute(
            "DELETE FROM public.audit_logs WHERE actor_user_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    if let Some(row) = before {
        let value: &str = row.get(0);
        let updated_at: SystemTime = row.get(1);
        fixture
            .db
            .execute(
                "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
                &[&key, &value, &updated_at],
            )
            .await
            .unwrap();
    } else {
        fixture
            .db
            .execute("DELETE FROM public.settings WHERE key=$1", &[&key])
            .await
            .unwrap();
    }
    fixture.cleanup().await;
    assert_eq!(wrong.0, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.1["reason"], "PASSWORD_INCORRECT");
    assert_eq!(setup.0, StatusCode::OK);
    assert_eq!(data["countdown"], 300);
    assert!(
        data["qr_code_url"]
            .as_str()
            .unwrap_or_default()
            .starts_with("otpauth://totp/Sub2API:")
    );
    assert_eq!(secret.len(), 32);
    assert_eq!(setup_token.len(), 64);
    assert_eq!(foreign.0, StatusCode::BAD_REQUEST);
    assert_eq!(foreign.1["reason"], "TOTP_SETUP_EXPIRED");
    assert_eq!(wrong_otp.1["reason"], "TOTP_INVALID_CODE");
    assert!(!pending.get::<_, bool>(0));
    assert!(pending.get::<_, Option<String>>(2).is_none());
    assert_eq!(
        [one.0, two.0]
            .into_iter()
            .filter(|status| *status == StatusCode::OK)
            .count(),
        1
    );
    assert!(stored.get::<_, bool>(0));
    assert!(stored.get::<_, Option<SystemTime>>(1).is_some());
    let encrypted: Option<String> = stored.get(2);
    assert!(encrypted.is_some_and(|ciphertext| !ciphertext.contains(secret)));
    assert!(!other_stored.get::<_, bool>(0));
    assert_eq!(audit.get::<_, i64>(0), 1);
    assert!(audit.get::<_, bool>(1));
    assert_eq!(login.1["data"]["requires_2fa"], true);
    assert_eq!(complete.0, StatusCode::OK);
    assert_eq!(wrong_disable.0, StatusCode::BAD_REQUEST);
    assert_eq!(wrong_disable.1["reason"], "PASSWORD_INCORRECT");
    assert!(still_enabled);
    assert_eq!(
        [disable_a.0, disable_b.0]
            .into_iter()
            .filter(|status| *status == StatusCode::OK)
            .count(),
        1
    );
    assert!(!cleared.get::<_, bool>(0));
    assert!(cleared.get::<_, Option<SystemTime>>(1).is_none());
    assert!(cleared.get::<_, Option<String>>(2).is_none());
    assert_eq!(status.0, StatusCode::OK);
    assert_eq!(status.1["data"]["enabled"], false);
    assert!(status.1["data"].get("enabled_at").is_none());
    assert_eq!(password_login.0, StatusCode::OK);
    assert!(password_login.1["data"]["access_token"].is_string());
    assert_eq!(pending_login.1["data"]["requires_2fa"], true);
    assert_eq!(rejected_challenge.0, StatusCode::BAD_REQUEST);
    assert_eq!(rejected_challenge.1["reason"], "TOTP_NOT_SETUP");
    assert_eq!(disable_again.0, StatusCode::BAD_REQUEST);
    assert_eq!(disable_again.1["reason"], "TOTP_NOT_SETUP");
    assert_eq!(disable_audit, 1);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn totp_step_up_protects_admin_key_revocation_by_session() {
    let mut fixture = Fixture::new().await;
    let (id, email, version) = fixture.user("admin").await;
    let (other_id, other_email, other_version) = fixture.user("user").await;
    let other = signed_token(other_id, &other_email, "user", other_version);
    // Go-generated ciphertext for a synthetic RFC 6238 secret.
    let encrypted =
        "AAAAAAAAAAAAAAAAs/elvRvCx7HeFnhbYMT/AJa7vDZ/ZOnti2Hdqc9BUWS0cfOsgFDYJQQpj1fQiHvk";
    fixture
        .db
        .execute(
            "UPDATE public.users SET totp_enabled=true,totp_secret_encrypted=$2 WHERE id=$1",
            &[&id, &encrypted],
        )
        .await
        .unwrap();
    let keys = ["step_up_enabled", "admin_api_key"];
    let before = fixture
        .db
        .query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&&keys[..]],
        )
        .await
        .unwrap();
    let set = "INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value";
    fixture.db.execute(set, &[&keys[0], &"true"]).await.unwrap();
    fixture
        .db
        .execute(set, &[&keys[1], &"synthetic-revocable-admin-key"])
        .await
        .unwrap();
    let acknowledgement_key = format!("admin_compliance_acknowledgement:{id}");
    let mut config = panel_config();
    config.panel.as_mut().unwrap().totp_encryption_key = Some("42".repeat(32));
    let router = application(config).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let session = |sid: &str| {
        let claims = access_claims(id, &email, "admin", version, sid, "", now as i64, 600).unwrap();
        sign_hs256(&claims, &JwtSecret::new(SECRET.as_bytes())).unwrap()
    };
    let first = session("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let second = session("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let revoke = |token| {
        router_json_request(
            router.clone(),
            "DELETE",
            "/api/v1/admin/settings/admin-api-key",
            token,
            serde_json::Value::Null,
        )
    };
    let verify = |token, payload| {
        router_json_request(
            router.clone(),
            "POST",
            "/api/v1/user/totp/step-up",
            token,
            payload,
        )
    };
    let without_ack = revoke(&first).await;
    fixture
        .db
        .execute(
            set,
            &[&acknowledgement_key, &r#"{"version":"v2026.06.10"}"#],
        )
        .await
        .unwrap();
    let ordinary_user = revoke(&other).await;
    let without_grant = revoke(&first).await;
    let wrong = verify(&first, serde_json::json!({"code":"xxxxxx"})).await;
    let key = ring::hmac::Key::new(
        ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        b"12345678901234567890",
    );
    let mac = ring::hmac::sign(&key, &(now / 30).to_be_bytes());
    let bytes = mac.as_ref();
    let offset = usize::from(bytes[19] & 15);
    let digest = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let code = format!("{:06}", (digest & 0x7fff_ffff) % 1_000_000);
    let verified = verify(&first, serde_json::json!({"code":code})).await;
    let different_session = revoke(&second).await;
    let row_sql = "SELECT EXISTS (SELECT 1 FROM public.settings WHERE key='admin_api_key')";
    let retained: bool = fixture.db.query_one(row_sql, &[]).await.unwrap().get(0);
    let revoked = revoke(&first).await;
    let deleted: bool = !fixture
        .db
        .query_one(row_sql, &[])
        .await
        .unwrap()
        .get::<_, bool>(0);
    let audit: i64 = fixture.db.query_one("SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND action='admin.admin_api_key.delete' AND status_code=200 AND request_body='' AND credential_masked=''", &[&id]).await.unwrap().get(0);
    fixture
        .db
        .execute(
            "DELETE FROM public.audit_logs WHERE actor_user_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    fixture
        .db
        .execute(
            "DELETE FROM public.settings WHERE key=ANY($1) OR key=$2",
            &[&&keys[..], &acknowledgement_key],
        )
        .await
        .unwrap();
    for setting in before {
        let key: &str = setting.get(0);
        let value: &str = setting.get(1);
        let updated_at: SystemTime = setting.get(2);
        fixture
            .db
            .execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
                &[&key, &value, &updated_at],
            )
            .await
            .unwrap();
    }
    fixture.cleanup().await;
    assert_eq!(without_ack.0, StatusCode::LOCKED);
    assert_eq!(without_ack.1["code"], "ADMIN_COMPLIANCE_ACK_REQUIRED");
    assert_eq!(ordinary_user.0, StatusCode::FORBIDDEN);
    assert_eq!(without_grant.0, StatusCode::FORBIDDEN);
    assert_eq!(without_grant.1["code"], "STEP_UP_REQUIRED");
    assert_eq!(wrong.1["reason"], "TOTP_INVALID_CODE");
    assert_eq!(verified.0, StatusCode::OK);
    assert_eq!(
        verified.1["data"],
        serde_json::json!({"verified":true,"expires_in":900})
    );
    assert_eq!(different_session.1["code"], "STEP_UP_REQUIRED");
    assert!(retained);
    assert_eq!(revoked.0, StatusCode::OK);
    assert_eq!(revoked.1["data"]["message"], "Admin API key deleted");
    assert!(deleted);
    assert_eq!(audit, 1);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn totp_email_verification_reaches_the_owner_and_is_consumed_once() {
    let mut fixture = Fixture::new().await;
    let (id, email, version) = fixture.user("user").await;
    let (enrolled_id, enrolled_email, enrolled_version) = fixture.user("user").await;
    let enrolled_token = signed_token(enrolled_id, &enrolled_email, "user", enrolled_version);
    fixture.db.execute(
        "UPDATE public.users SET totp_enabled=true,totp_secret_encrypted='synthetic-enrollment',totp_enabled_at=now() WHERE id=$1",
        &[&enrolled_id],
    ).await.unwrap();
    let token = signed_token(id, &email, "user", version);
    let keys = [
        "totp_enabled",
        "email_verify_enabled",
        "smtp_host",
        "smtp_port",
        "smtp_from",
        "smtp_username",
        "smtp_password",
        "smtp_use_tls",
    ];
    let before = fixture
        .db
        .query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&&keys[..]],
        )
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let set = "INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value";
    for (key, value) in keys.iter().zip([
        "true",
        "true",
        "127.0.0.1",
        &port,
        "sender@example.invalid",
        "",
        "",
        "false",
    ]) {
        fixture.db.execute(set, &[key, &value]).await.unwrap();
    }
    let captures = tokio::spawn(async move {
        let first = capture_verification_mail(&listener).await;
        let second = capture_verification_mail(&listener).await;
        (first, second)
    });
    let mut config = panel_config();
    config.panel.as_mut().unwrap().totp_encryption_key = Some("42".repeat(32));
    let router = application(config).unwrap();
    let post = |path, data| router_json_request(router.clone(), "POST", path, &token, data);
    let send_path = "/api/v1/user/totp/send-code";
    let disable_path = "/api/v1/user/totp/disable";
    let send = post(send_path, serde_json::Value::Null).await;
    let cooldown = post(send_path, serde_json::Value::Null).await;
    let enrolled_post =
        |path, data| router_json_request(router.clone(), "POST", path, &enrolled_token, data);
    let enrolled_send = enrolled_post(send_path, serde_json::Value::Null).await;
    let missing = post(
        "/api/v1/user/totp/setup",
        serde_json::json!({"password":"synthetic-password-0"}),
    )
    .await;
    let ((recipient, code), (enrolled_recipient, enrolled_code)) =
        if send.0 == StatusCode::OK && enrolled_send.0 == StatusCode::OK {
            tokio::time::timeout(std::time::Duration::from_secs(3), captures)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default()
        } else {
            captures.abort();
            Default::default()
        };
    let setup = post(
        "/api/v1/user/totp/setup",
        serde_json::json!({"email_code":code}),
    )
    .await;
    let replay = post(
        "/api/v1/user/totp/setup",
        serde_json::json!({"email_code":code}),
    )
    .await;
    let disable_missing = enrolled_post(
        disable_path,
        serde_json::json!({"password":"synthetic-password-1"}),
    )
    .await;
    let other_setup = post(
        "/api/v1/user/totp/setup",
        serde_json::json!({"email_code":enrolled_code}),
    )
    .await;
    let disabled = enrolled_post(
        disable_path,
        serde_json::json!({"email_code":enrolled_code}),
    )
    .await;
    let cleared: bool = fixture.db.query_one(
        "SELECT NOT totp_enabled AND totp_secret_encrypted IS NULL AND totp_enabled_at IS NULL FROM public.users WHERE id=$1",
        &[&enrolled_id],
    ).await.unwrap().get(0);
    let audit: i64 = fixture.db.query_one(
        "SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND action='user.totp.disable.create' AND request_body='' AND credential_masked=''",
        &[&enrolled_id],
    ).await.unwrap().get(0);
    fixture
        .db
        .execute(
            "DELETE FROM public.audit_logs WHERE actor_user_id=$1",
            &[&enrolled_id],
        )
        .await
        .unwrap();
    fixture
        .db
        .execute(
            "DELETE FROM public.settings WHERE key=ANY($1)",
            &[&&keys[..]],
        )
        .await
        .unwrap();
    for setting in before {
        let key: &str = setting.get(0);
        let value: &str = setting.get(1);
        let updated_at: SystemTime = setting.get(2);
        fixture
            .db
            .execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
                &[&key, &value, &updated_at],
            )
            .await
            .unwrap();
    }
    fixture.cleanup().await;
    assert_eq!(send.0, StatusCode::OK);
    assert_eq!(send.1["data"]["success"], true);
    assert_eq!(cooldown.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cooldown.1["reason"], "VERIFY_CODE_TOO_FREQUENT");
    assert_eq!(missing.1["reason"], "VERIFY_CODE_REQUIRED");
    assert_eq!(recipient, format!("<{email}>"));
    assert_eq!(code.len(), 6);
    assert_eq!(setup.0, StatusCode::OK);
    assert_eq!(replay.1["reason"], "INVALID_VERIFY_CODE");
    assert_eq!(enrolled_send.0, StatusCode::OK);
    assert_eq!(enrolled_recipient, format!("<{enrolled_email}>"));
    assert_eq!(enrolled_code.len(), 6);
    assert_eq!(disable_missing.1["reason"], "VERIFY_CODE_REQUIRED");
    assert_eq!(other_setup.1["reason"], "INVALID_VERIFY_CODE");
    assert_eq!(disabled.0, StatusCode::OK);
    assert!(cleared);
    assert_eq!(audit, 1);
}

async fn capture_verification_mail(listener: &tokio::net::TcpListener) -> (String, String) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (socket, _) = listener.accept().await.unwrap();
    let mut smtp = BufReader::new(socket);
    smtp.get_mut()
        .write_all(b"220 local test SMTP\r\n")
        .await
        .unwrap();
    let mut line = String::new();
    let mut recipient = String::new();
    let mut code = String::new();
    let mut in_data = false;
    while smtp.read_line(&mut line).await.unwrap() != 0 {
        let trimmed = line.trim_end();
        let reply = if trimmed == "." && in_data {
            smtp.get_mut().write_all(b"250 queued\r\n").await.unwrap();
            break;
        } else if in_data {
            if trimmed.len() == 6 && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                code = trimmed.to_owned();
            }
            line.clear();
            continue;
        } else if trimmed == "DATA" {
            in_data = true;
            "354 send message\r\n"
        } else {
            if let Some(address) = trimmed.strip_prefix("RCPT TO:") {
                recipient = address.to_owned();
            }
            "250 accepted\r\n"
        };
        smtp.get_mut().write_all(reply.as_bytes()).await.unwrap();
        line.clear();
    }
    (recipient, code)
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn password_registration_checks_go_gates_before_creating_an_account() {
    let fixture = Fixture::new().await;
    let email = format!("{}@example.invalid", fixture.prefix);
    let keys = [
        "backend_mode_enabled",
        "registration_enabled",
        "email_verify_enabled",
        "invitation_code_enabled",
        "turnstile_enabled",
        "tencent_captcha_enabled",
        "aliyun_captcha_enabled",
    ];
    let before = fixture
        .db
        .query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&&keys[..]],
        )
        .await
        .unwrap();
    let clear = "DELETE FROM public.settings WHERE key=ANY($1)";
    fixture.db.execute(clear, &[&&keys[..]]).await.unwrap();
    let set = "INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value";
    let valid = serde_json::json!({"email":email,"password":"synthetic-signup-password"});
    let register =
        |router, payload| router_json_request(router, "POST", "/api/v1/auth/register", "", payload);
    let router = application(panel_config()).unwrap();
    let disabled = register(router.clone(), valid.clone()).await;
    let malformed = register(
        router.clone(),
        serde_json::json!({"email":email,"password":"short"}),
    )
    .await;
    fixture.db.execute(set, &[&keys[0], &"true"]).await.unwrap();
    let backend_only = register(router.clone(), serde_json::Value::Null).await;
    fixture
        .db
        .execute(set, &[&keys[0], &"false"])
        .await
        .unwrap();
    fixture.db.execute(set, &[&keys[1], &"true"]).await.unwrap();
    let reserved = register(router.clone(), serde_json::json!({"email":"synthetic@OIDC-CONNECT.INVALID","password":"synthetic-signup-password"})).await;
    fixture.db.execute(set, &[&keys[3], &"true"]).await.unwrap();
    let invited = register(router.clone(), valid.clone()).await;
    fixture
        .db
        .execute(set, &[&keys[3], &"false"])
        .await
        .unwrap();
    fixture.db.execute(set, &[&keys[2], &"true"]).await.unwrap();
    let unverified = register(router.clone(), valid.clone()).await;
    let throttled = register(router, valid.clone()).await;
    fixture.db.execute(set, &[&keys[4], &"true"]).await.unwrap();
    fixture.db.execute(set, &[&keys[5], &"true"]).await.unwrap();
    let router = application(panel_config()).unwrap();
    let conflict = register(router.clone(), valid.clone()).await;
    fixture
        .db
        .execute(set, &[&keys[5], &"false"])
        .await
        .unwrap();
    let captcha = register(router, valid).await;
    let created: bool = fixture
        .db
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM public.users WHERE email=$1)",
            &[&email],
        )
        .await
        .unwrap()
        .get(0);
    fixture.db.execute(clear, &[&&keys[..]]).await.unwrap();
    for setting in before {
        let key: &str = setting.get(0);
        let value: &str = setting.get(1);
        let updated_at: SystemTime = setting.get(2);
        fixture
            .db
            .execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
                &[&key, &value, &updated_at],
            )
            .await
            .unwrap();
    }
    assert_eq!(disabled.0, StatusCode::FORBIDDEN);
    assert_eq!(disabled.1["reason"], "REGISTRATION_DISABLED");
    assert_eq!(malformed.0, StatusCode::BAD_REQUEST);
    assert_eq!(backend_only.0, StatusCode::FORBIDDEN);
    assert_eq!(
        backend_only.1["message"],
        "Backend mode is active. Registration and self-service auth flows are disabled."
    );
    assert_eq!(reserved.1["reason"], "EMAIL_RESERVED");
    assert_eq!(invited.1["reason"], "INVITATION_CODE_REQUIRED");
    assert_eq!(unverified.1["reason"], "EMAIL_VERIFY_REQUIRED");
    assert_eq!(throttled.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(conflict.1["reason"], "CAPTCHA_PROVIDER_CONFLICT");
    assert_eq!(captcha.1["reason"], "TURNSTILE_NOT_CONFIGURED");
    assert!(!created);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn password_registration_creates_one_account_for_concurrent_email_aliases() {
    let mut fixture = Fixture::new().await;
    let first_email = format!("{}alias@gmail.com", fixture.prefix);
    let second_email = format!("{}.alias+signup@googlemail.com", fixture.prefix);
    let password = "synthetic-signup-password";
    let settings = [
        ("backend_mode_enabled", "false"),
        ("registration_enabled", "true"),
        ("email_verify_enabled", "false"),
        ("invitation_code_enabled", "false"),
        ("turnstile_enabled", "false"),
        ("tencent_captcha_enabled", "false"),
        ("aliyun_captcha_enabled", "false"),
        ("session_binding_enabled", "false"),
        ("registration_email_suffix_whitelist", "[]"),
        ("registration_email_blacklist", "[]"),
        ("default_balance", "12.5"),
        ("default_concurrency", "7"),
        ("default_user_rpm_limit", "21"),
        ("default_subscriptions", "[]"),
        ("default_platform_quotas", "{}"),
        ("auth_source_default_email_grant_on_signup", "false"),
    ];
    let keys: Vec<&str> = settings.iter().map(|(key, _)| *key).collect();
    let before = fixture
        .db
        .query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&keys],
        )
        .await
        .unwrap();
    for (key, value) in settings {
        fixture.db.execute("INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&key,&value]).await.unwrap();
    }
    let first_router = application(panel_config()).unwrap();
    let second_router = application(panel_config()).unwrap();
    let register = |router, email| {
        router_json_request(
            router,
            "POST",
            "/api/v1/auth/register",
            "",
            serde_json::json!({"email":email,"password":password,"role":"admin","balance":99}),
        )
    };
    let (first, second) = tokio::join!(
        register(first_router.clone(), &first_email),
        register(second_router, &second_email)
    );
    let (winner, duplicate) = if first.0 == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    let rows = fixture.db.query("SELECT id,email,role,status,balance::text,concurrency,rpm_limit,signup_source,last_login_at IS NOT NULL AND last_active_at IS NOT NULL,password_hash LIKE '$2a$%' FROM public.users WHERE email=$1 OR email=$2", &[&first_email,&second_email]).await.unwrap();
    fixture
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    let access = winner.1["data"]["access_token"]
        .as_str()
        .unwrap_or_default();
    let profile = get("/api/v1/user/profile", access).await;
    let email = winner.1["data"]["user"]["email"]
        .as_str()
        .unwrap_or_default();
    let login = router_json_request(
        first_router,
        "POST",
        "/api/v1/auth/login",
        "",
        serde_json::json!({"email":email,"password":password}),
    )
    .await;
    fixture
        .db
        .execute("DELETE FROM public.settings WHERE key=ANY($1)", &[&keys])
        .await
        .unwrap();
    for setting in before {
        let key: &str = setting.get(0);
        let value: &str = setting.get(1);
        let updated_at: SystemTime = setting.get(2);
        fixture
            .db
            .execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
                &[&key, &value, &updated_at],
            )
            .await
            .unwrap();
    }
    fixture.cleanup().await;
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(duplicate.0, StatusCode::CONFLICT);
    assert_eq!(duplicate.1["reason"], "EMAIL_EXISTS");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<_, &str>(1), email);
    assert_eq!(row.get::<_, &str>(2), "user");
    assert_eq!(row.get::<_, &str>(3), "active");
    assert_eq!(row.get::<_, &str>(4), "12.50000000");
    assert_eq!(row.get::<_, i32>(5), 7);
    assert_eq!(row.get::<_, i32>(6), 21);
    assert_eq!(row.get::<_, &str>(7), "email");
    assert!(row.get::<_, bool>(8));
    assert!(row.get::<_, bool>(9));
    assert_eq!(winner.1["data"]["user"]["id"], row.get::<_, i64>(0));
    assert_eq!(winner.1["data"]["token_type"], "Bearer");
    assert!(
        winner.1["data"]["refresh_token"]
            .as_str()
            .is_some_and(|token| token.starts_with("rt_"))
    );
    assert_eq!(profile.0, StatusCode::OK);
    assert_eq!(login.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn public_registration_verification_checks_delivery_and_consumes_the_code_once() {
    let mut fixture = Fixture::new().await;
    let (_, existing, _) = fixture.user("user").await;
    let (local, domain) = existing.split_once('@').unwrap();
    let existing_alias = format!("{local}+signup@{domain}");
    let email = format!("{}@example.invalid", fixture.prefix);
    let other = format!("{}+other@example.invalid", fixture.prefix);
    let blocked = format!("{}-blocked@example.invalid", fixture.prefix);
    let blacklist = serde_json::json!([blocked]).to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let settings = [
        ("backend_mode_enabled", "false"),
        ("registration_enabled", "true"),
        ("email_verify_enabled", "true"),
        ("invitation_code_enabled", "false"),
        ("turnstile_enabled", "false"),
        ("tencent_captcha_enabled", "false"),
        ("aliyun_captcha_enabled", "false"),
        ("session_binding_enabled", "false"),
        ("registration_email_suffix_whitelist", "[]"),
        ("registration_email_blacklist", blacklist.as_str()),
        ("default_subscriptions", "[]"),
        ("default_platform_quotas", "{}"),
        ("auth_source_default_email_grant_on_signup", "false"),
        ("smtp_host", "127.0.0.1"),
        ("smtp_port", port.as_str()),
        ("smtp_from", "sender@example.invalid"),
        ("smtp_username", ""),
        ("smtp_password", ""),
        ("smtp_use_tls", "false"),
    ];
    let keys: Vec<_> = settings.iter().map(|(key, _)| *key).collect();
    let before = fixture
        .db
        .query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&keys],
        )
        .await
        .unwrap();
    let set = "INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value";
    for (key, value) in settings {
        fixture.db.execute(set, &[&key, &value]).await.unwrap();
    }
    let capture = tokio::spawn(async move { capture_verification_mail(&listener).await });
    let router = application(panel_config()).unwrap();
    let send = |data| {
        router_json_request(
            router.clone(),
            "POST",
            "/api/v1/auth/send-verify-code",
            "",
            data,
        )
    };
    fixture
        .db
        .execute(set, &[&"backend_mode_enabled", &"true"])
        .await
        .unwrap();
    let backend_only = send(serde_json::Value::Null).await;
    fixture
        .db
        .execute(set, &[&"backend_mode_enabled", &"false"])
        .await
        .unwrap();
    fixture
        .db
        .execute(set, &[&"registration_enabled", &"false"])
        .await
        .unwrap();
    let disabled = send(serde_json::json!({"email": email})).await;
    fixture
        .db
        .execute(set, &[&"registration_enabled", &"true"])
        .await
        .unwrap();
    let duplicate = send(serde_json::json!({"email": existing_alias})).await;
    let denied = send(serde_json::json!({"email": blocked})).await;
    let sent = send(serde_json::json!({"email": email})).await;
    let cooldown = send(serde_json::json!({"email": email.to_ascii_uppercase()})).await;
    let limited = send(serde_json::json!({"email": other})).await;
    let (recipient, code) = if sent.0 == StatusCode::OK {
        tokio::time::timeout(std::time::Duration::from_secs(3), capture)
            .await
            .unwrap()
            .unwrap()
    } else {
        capture.abort();
        (String::new(), String::new())
    };
    let register = |email, code| {
        router_json_request(
            router.clone(),
            "POST",
            "/api/v1/auth/register",
            "",
            serde_json::json!({"email":email,"password":"synthetic-signup-password","verify_code":code}),
        )
    };
    fixture
        .db
        .execute(set, &[&"invitation_code_enabled", &"true"])
        .await
        .unwrap();
    let bad_invitation = router_json_request(
        router.clone(), "POST", "/api/v1/auth/register", "",
        serde_json::json!({"email":email,"password":"synthetic-signup-password","verify_code":code,"invitation_code":fixture.prefix}),
    ).await;
    fixture
        .db
        .execute(set, &[&"invitation_code_enabled", &"false"])
        .await
        .unwrap();
    let wrong_recipient = register(other.as_str(), code.as_str()).await;
    let wrong_code = register(email.as_str(), "not-a-code").await;
    let (first, second) = tokio::join!(
        register(email.as_str(), code.as_str()),
        register(email.as_str(), code.as_str())
    );
    let (winner, replay) = if first.0 == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    let rows = fixture
        .db
        .query(
            "SELECT id,email FROM public.users WHERE email=$1 OR email=$2",
            &[&email, &other],
        )
        .await
        .unwrap();
    fixture
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    fixture
        .db
        .execute("DELETE FROM public.settings WHERE key=ANY($1)", &[&keys])
        .await
        .unwrap();
    for setting in before {
        let key: &str = setting.get(0);
        let value: &str = setting.get(1);
        let updated_at: SystemTime = setting.get(2);
        fixture
            .db
            .execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
                &[&key, &value, &updated_at],
            )
            .await
            .unwrap();
    }
    fixture.cleanup().await;
    assert_eq!(sent.0, StatusCode::OK);
    assert_eq!(
        sent.1["data"],
        serde_json::json!({"message":"Verification code sent successfully","countdown":60})
    );
    assert_eq!(backend_only.0, StatusCode::FORBIDDEN);
    assert_eq!(disabled.1["reason"], "REGISTRATION_DISABLED");
    assert_eq!(duplicate.1["reason"], "EMAIL_EXISTS");
    assert_eq!(denied.1["reason"], "EMAIL_BLOCKED");
    assert_eq!(cooldown.1["reason"], "VERIFY_CODE_TOO_FREQUENT");
    assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.1["error"], "rate limit exceeded");
    assert_eq!(recipient, format!("<{email}>"));
    assert_eq!(code.len(), 6);
    assert_eq!(bad_invitation.1["reason"], "INVITATION_CODE_INVALID");
    assert_eq!(wrong_recipient.1["reason"], "INVALID_VERIFY_CODE");
    assert_eq!(wrong_code.1["reason"], "INVALID_VERIFY_CODE");
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(replay.1["reason"], "INVALID_VERIFY_CODE");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, &str>(1), email);
}

#[path = "panel_postgres/email_binding.rs"]
mod email_binding;
#[path = "panel_postgres/first_bind.rs"]
mod first_bind;
#[path = "panel_postgres/invitations.rs"]
mod invitations;

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_create_custom_is_atomic_and_rejections_are_uniform() {
    use serde_json::json;
    let mut f = Fixture::new().await;
    let (a, email, version) = f.user("user").await;
    let first = signed_token(a, &email, "user", version);
    let (b, email, version) = f.user("user").await;
    let second = signed_token(b, &email, "user", version);
    let app = application(panel_config()).unwrap();
    let value = format!("{}_Key", f.prefix);
    let create = |token: &str, key: &str| {
        let token = token.to_owned();
        let payload = json!({"name":"synthetic", "custom_key":key});
        let router = app.clone();
        async move { router_json_request(router, "POST", "/api/v1/keys", &token, payload).await }
    };
    let (left, right) = tokio::join!(create(&first, &value), create(&second, &value));
    let (winner, owner, other, loser) = if left.0 == StatusCode::OK {
        (left, a, &second, right)
    } else {
        (right, b, &first, left)
    };
    let invalid = create(other, "short").await;
    let symbols = create(other, &format!("{}!", f.prefix)).await;
    let oversized = create(other, &"a".repeat(129)).await;
    let mut errors = vec![];
    for _ in 1..20 {
        errors.push(create(other, &value).await);
    }
    let limited = create(other, "short").await;
    let rows =
        f.db.query(
            "SELECT user_id,key=$2 FROM public.api_keys WHERE user_id=ANY($1)",
            &[&f.users, &value],
        )
        .await
        .unwrap();
    let audits = f.db.query("SELECT actor_user_id,position($2 in to_jsonb(a)::text)=0 FROM public.audit_logs a WHERE actor_user_id=ANY($1)", &[&f.users,&value]).await.unwrap();
    let hashes:Vec<String> = f.db.query("DELETE FROM public.api_keys WHERE user_id=ANY($1) RETURNING encode(sha256(convert_to(key,'UTF8')),'hex')", &[&f.users]).await.unwrap().iter().map(|r|r.get(0)).collect();
    f.db.execute(
        "DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key::text=ANY($1)",
        &[&hashes],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=ANY($1)",
        &[&f.users],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(winner.0, StatusCode::OK);
    assert!(winner.1["data"]["key"].as_str() == Some(value.as_str()));
    assert_eq!(winner.1["data"]["user_id"], owner);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get::<_, bool>(1) && rows[0].get::<_, i64>(0) == owner);
    assert_eq!(audits.len(), 1);
    assert!(audits[0].get::<_, bool>(1) && audits[0].get::<_, i64>(0) == owner);
    let expected = json!({"code":400,"reason":"API_KEY_UNAVAILABLE","message":"unable to use this key, please choose another"});
    for reply in [invalid, symbols, oversized, loser]
        .into_iter()
        .chain(errors)
    {
        assert_eq!(reply.0, StatusCode::BAD_REQUEST);
        assert!(reply.1 == expected);
    }
    assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.1["reason"], "API_KEY_RATE_LIMITED");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_create_generates_an_owned_key_and_rejects_invalid_controls() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let token = signed_token(id, &email, "user", version);
    let group: i64 =
        f.db.query_one(
            "INSERT INTO public.groups(name,is_exclusive) VALUES($1,true) RETURNING id",
            &[&f.prefix],
        )
        .await
        .unwrap()
        .get(0);
    let (_denied, _denied_body) = post_key(
        &token,
        serde_json::json!({"name":"no access","group_id":group}),
    )
    .await;
    let (custom, custom_error) = post_key(
        &token,
        serde_json::json!({"name":"custom","custom_key":"too-short"}),
    )
    .await;
    let (invalid, _) = post_key(
        &token,
        serde_json::json!({"name":"negative quota","quota":-1}),
    )
    .await;
    f.db.execute(
        "INSERT INTO public.user_allowed_groups(user_id,group_id) VALUES($1,$2)",
        &[&id, &group],
    )
    .await
    .unwrap();
    let malformed_ip = post_key(
        &token,
        serde_json::json!({"name":"invalid ACL","ip_blacklist":["2001:db8::/129"]}),
    )
    .await;
    let (status, body) = post_key(
        &token,
        serde_json::json!({"name":"<Test>&","group_id":group,"quota":12.5,"expires_in_days":2,"rate_limit_5h":1.5,"rate_limit_1d":2.5,"rate_limit_7d":3.5,"ip_whitelist":["192.0.2.128/24","2001:db8::/48"],"ip_blacklist":["192.0.2.30"]}),
    )
    .await;
    let live = f.db.query("SELECT id,key,name,quota::float8,group_id,(expires_at > created_at),rate_limit_5h::float8,rate_limit_1d::float8,rate_limit_7d::float8 FROM public.api_keys WHERE user_id=$1", &[&id]).await.unwrap();
    let audits = f.db.query("SELECT action,extra->'params'->>'id',request_body,credential_masked FROM public.audit_logs WHERE actor_user_id=$1", &[&id]).await.unwrap();
    let hashes: Vec<String> = f.db.query("SELECT encode(sha256(convert_to(key,'UTF8')),'hex') FROM public.api_keys WHERE user_id=$1", &[&id]).await.unwrap().iter().map(|row| row.get(0)).collect();
    f.db.execute("DELETE FROM public.api_keys WHERE user_id=$1", &[&id])
        .await
        .unwrap();
    f.db.execute(
        "DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key::text=ANY($1)",
        &[&hashes],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=$1",
        &[&id],
    )
    .await
    .unwrap();
    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=$1", &[&group])
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(_denied, StatusCode::FORBIDDEN);
    assert_eq!(_denied_body["reason"], "GROUP_NOT_ALLOWED");
    assert_eq!(custom, StatusCode::BAD_REQUEST);
    assert_eq!(custom_error["reason"], "API_KEY_UNAVAILABLE");
    assert_eq!(invalid, StatusCode::BAD_REQUEST);
    assert_eq!(live.len(), 1);
    assert_eq!(audits.len(), 1);
    let (key_id, raw): (i64, String) = (live[0].get(0), live[0].get(1));
    let secret = raw.strip_prefix("sk-").unwrap();
    assert!(
        secret.len() == 64
            && secret
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert!(body["data"]["key"].as_str() == Some(&raw));
    assert_eq!(body["data"]["user_id"], id);
    assert_eq!(body["data"]["group_id"], group);
    assert_eq!(body["data"]["name"], "&lt;Test&gt;&amp;");
    assert_eq!(body["data"]["quota"], 12.5);
    assert_eq!(body["data"]["rate_limit_5h"], 1.5);
    assert_eq!(body["data"]["rate_limit_1d"], 2.5);
    assert_eq!(body["data"]["rate_limit_7d"], 3.5);
    assert_eq!(
        body["data"]["ip_whitelist"],
        serde_json::json!(["192.0.2.128/24", "2001:db8::/48"])
    );
    assert_eq!(
        body["data"]["ip_blacklist"],
        serde_json::json!(["192.0.2.30"])
    );
    assert_eq!(malformed_ip.0, StatusCode::BAD_REQUEST);
    assert_eq!(malformed_ip.1["message"], "Invalid IP or CIDR pattern");
    assert!(
        body["data"]["expires_at"]
            .as_str()
            .is_some_and(|v| v.ends_with('Z'))
    );
    assert!(live[0].get::<_, bool>(5));
    assert_eq!(live[0].get::<_, f64>(6), 1.5);
    assert_eq!(live[0].get::<_, f64>(7), 2.5);
    assert_eq!(live[0].get::<_, f64>(8), 3.5);
    assert_eq!(audits[0].get::<_, String>(0), "keys.create");
    assert_eq!(audits[0].get::<_, String>(1), key_id.to_string());
    assert!(audits[0].get::<_, String>(2).is_empty());
    assert!(audits[0].get::<_, String>(3).is_empty());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn generated_key_limits_include_deleted_rows_and_serialize_writers() {
    let mut f = Fixture::new().await;
    let (hourly, hourly_email, hourly_version) = f.user("user").await;
    let (active, active_email, active_version) = f.user("user").await;
    f.db.execute("INSERT INTO public.api_keys(user_id,key,name,deleted_at) SELECT $1,$2::text || '-recent-' || i,'recent',NOW() FROM generate_series(1,59) AS i", &[&hourly,&f.prefix]).await.unwrap();
    f.db.execute("INSERT INTO public.api_keys(user_id,key,name,status,created_at) SELECT $1,$2::text || '-old-' || i,'old','disabled',NOW()-INTERVAL '1 day' FROM generate_series(1,200) AS i", &[&active,&f.prefix]).await.unwrap();
    let hourly_token = signed_token(hourly, &hourly_email, "user", hourly_version);
    let active_token = signed_token(active, &active_email, "user", active_version);
    let (a, b) = tokio::join!(
        post_key(&hourly_token, serde_json::json!({"name":"concurrent A"})),
        post_key(&hourly_token, serde_json::json!({"name":"concurrent B"})),
    );
    let c = post_key(&active_token, serde_json::json!({"name":"over count"})).await;
    let live: i64 =
        f.db.query_one(
            "SELECT count(*) FROM public.api_keys WHERE user_id=$1 AND deleted_at IS NULL",
            &[&hourly],
        )
        .await
        .unwrap()
        .get(0);
    let hashes: Vec<String> = f.db.query("SELECT encode(sha256(convert_to(key,'UTF8')),'hex') FROM public.api_keys WHERE user_id IN ($1,$2)", &[&hourly,&active]).await.unwrap().iter().map(|row|row.get(0)).collect();
    f.db.execute(
        "DELETE FROM public.api_keys WHERE user_id IN ($1,$2)",
        &[&hourly, &active],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key::text=ANY($1)",
        &[&hashes],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id IN ($1,$2)",
        &[&hourly, &active],
    )
    .await
    .unwrap();
    f.cleanup().await;
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);
    let limited = if a.0 == StatusCode::TOO_MANY_REQUESTS {
        a.1
    } else {
        b.1
    };
    assert_eq!(limited["reason"], "API_KEY_CREATE_RATE_LIMITED");
    assert_eq!(live, 1);
    assert_eq!(c.0, StatusCode::FORBIDDEN);
    assert_eq!(c.1["reason"], "API_KEY_COUNT_EXCEEDED");
}

async fn put_key(
    id: i64,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = application(panel_config())
        .unwrap()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/keys/{id}"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_update_preserves_usage_unless_requested_and_audits_the_change() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, foreign_email, foreign_version) = f.user("user").await;
    let secret = format!("synthetic-{}", f.prefix);
    let key: i64 = f.db.query_one("INSERT INTO public.api_keys(user_id,key,name,status,quota,quota_used,rate_limit_5h,usage_5h,window_5h_start,expires_at) VALUES($1,$2,'Synthetic update','quota_exhausted',2,3,4,1,NOW(),NOW()+INTERVAL '1 day') RETURNING id", &[&owner,&secret]).await.unwrap().get(0);
    let token = signed_token(owner, &email, "user", version);
    let foreign = signed_token(other, &foreign_email, "user", foreign_version);
    let denied = put_key(key, &foreign, serde_json::json!({"name":"Not mine"})).await;
    let invalid = put_key(key, &token, serde_json::json!({"expires_at":"yesterday"})).await;
    let expanded = put_key(
        key,
        &token,
        serde_json::json!({"name":"<Changed>","quota":5}),
    )
    .await;
    let reset = put_key(
        key,
        &token,
        serde_json::json!({"reset_quota":true,"expires_at":"","status":"inactive","group_id":null,"ip_whitelist":[],"ip_blacklist":[],"rate_limit_5h":0,"rate_limit_1d":0,"rate_limit_7d":0}),
    )
    .await;
    let row = f.db.query_one("SELECT key,name,status,quota::float8,quota_used::float8,usage_5h::float8,expires_at IS NULL FROM public.api_keys WHERE id=$1", &[&key]).await.unwrap();
    let audits = f.db.query("SELECT status_code,extra->'params'->>'id',request_body,credential_masked FROM public.audit_logs WHERE actor_user_id=$1 AND action='keys.update'", &[&owner]).await.unwrap();
    let invalidations: i64 = f.db.query_one("SELECT count(*) FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap().get(0);
    f.db.execute("DELETE FROM public.api_keys WHERE id=$1", &[&key])
        .await
        .unwrap();
    f.db.execute("DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(expanded.0, StatusCode::OK);
    assert_eq!(expanded.1["data"]["quota_used"], 3.0);
    assert_eq!(expanded.1["data"]["status"], "active");
    assert_eq!(expanded.1["data"]["usage_5h"], 1.0);
    assert_eq!(reset.0, StatusCode::OK);
    assert_eq!(reset.1["data"]["status"], "inactive");
    assert_eq!(reset.1["data"]["quota_used"], 0.0);
    assert_eq!(reset.1["data"]["rate_limit_5h"], 0.0);
    assert_eq!(reset.1["data"]["ip_whitelist"], serde_json::json!([]));
    assert_eq!(reset.1["data"]["expires_at"], serde_json::Value::Null);
    assert_eq!(denied.0, StatusCode::NOT_FOUND);
    assert!(!denied.1.to_string().contains(&secret));
    assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
    assert!(row.get::<_, String>(0) == secret);
    assert_eq!(row.get::<_, String>(1), "&lt;Changed&gt;");
    assert_eq!(row.get::<_, String>(2), "inactive");
    assert_eq!(row.get::<_, f64>(3), 5.0);
    assert_eq!(row.get::<_, f64>(4), 0.0);
    assert_eq!(row.get::<_, f64>(5), 1.0);
    assert!(row.get::<_, bool>(6));
    assert_eq!(audits.len(), 2);
    assert_eq!(invalidations, 2);
    for audit in audits {
        assert_eq!(audit.get::<_, i32>(0), 200);
        assert_eq!(audit.get::<_, String>(1), key.to_string());
        assert!(audit.get::<_, String>(2).is_empty());
        assert!(audit.get::<_, String>(3).is_empty());
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_acl_edits_preserve_unspecified_rules_and_take_effect_in_the_gateway() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, other_email, other_version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let foreign = signed_token(other, &other_email, "user", other_version);
    let secret = format!("synthetic-acl-{}", f.prefix);
    let key: i64 = f.db.query_one(
        r#"INSERT INTO public.api_keys(user_id,key,name,ip_blacklist) VALUES($1,$2,'ACL fixture','["127.0.0.1"]'::jsonb) RETURNING id"#,
        &[&owner, &secret],
    ).await.unwrap().get(0);
    let app = application(panel_config()).unwrap();
    let gateway = |addr: [u8; 4]| {
        let request = Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header("Authorization", format!("Bearer {secret}"))
            .extension(ConnectInfo(SocketAddr::from((addr, 40000))))
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap().status() }
    };
    let private = put_key(key, &foreign, serde_json::json!({"ip_blacklist":[]})).await;
    let updated = put_key(
        key,
        &token,
        serde_json::json!({"ip_whitelist":["127.0.0.0/8"]}),
    )
    .await;
    let still_denied = gateway([127, 0, 0, 1]).await;
    let invalid = put_key(
        key,
        &token,
        serde_json::json!({"ip_whitelist":["127.0.0.1/33"],"ip_blacklist":[]}),
    )
    .await;
    let after_rejection = gateway([127, 0, 0, 1]).await;
    let cleared = put_key(
        key,
        &token,
        serde_json::json!({"ip_whitelist":null,"ip_blacklist":[]}),
    )
    .await;
    let now_allowed = gateway([127, 0, 0, 1]).await;
    let outside = gateway([192, 0, 2, 1]).await;
    let persisted = get(&format!("/api/v1/keys/{key}"), &token).await;
    let audits: i64 = f.db.query_one("SELECT count(*) FROM public.audit_logs WHERE actor_user_id IN ($1,$2) AND action='keys.update' AND request_body=''", &[&owner,&other]).await.unwrap().get(0);
    let events: i64 = f.db.query_one("SELECT count(*) FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap().get(0);
    f.db.execute("DELETE FROM public.api_keys WHERE id=$1", &[&key])
        .await
        .unwrap();
    f.db.execute("DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(updated.0, StatusCode::OK);
    assert_eq!(
        updated.1["data"]["ip_whitelist"],
        serde_json::json!(["127.0.0.0/8"])
    );
    assert_eq!(
        updated.1["data"]["ip_blacklist"],
        serde_json::json!(["127.0.0.1"])
    );
    assert_eq!(private.0, StatusCode::NOT_FOUND);
    assert_eq!(still_denied, StatusCode::FORBIDDEN);
    assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.1["reason"], "INVALID_IP_PATTERN");
    assert_eq!(after_rejection, StatusCode::FORBIDDEN);
    assert_eq!(cleared.0, StatusCode::OK);
    assert_eq!(now_allowed, StatusCode::SERVICE_UNAVAILABLE); // No upstream configured.
    assert_eq!(outside, StatusCode::FORBIDDEN);
    assert_eq!(persisted.0, StatusCode::OK);
    assert_eq!(
        persisted.1["data"]["ip_whitelist"],
        serde_json::json!(["127.0.0.0/8"])
    );
    assert!(
        persisted.1["data"]["ip_blacklist"]
            .as_array()
            .is_some_and(Vec::is_empty)
            || persisted.1["data"]["ip_blacklist"].is_null()
    );
    assert_eq!(audits, 2);
    assert_eq!(events, 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_rate_limit_update_and_reset_are_atomic() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let secret = format!("synthetic-rates-{}", f.prefix);
    let key: i64 = f.db.query_one(
        "INSERT INTO public.api_keys(user_id,key,name,rate_limit_5h,rate_limit_1d,rate_limit_7d,usage_5h,usage_1d,usage_7d,window_5h_start,window_1d_start,window_7d_start) VALUES($1,$2,'Rate fixture',4,5,6,1,2,3,NOW(),NOW(),NOW()) RETURNING id",
        &[&owner, &secret],
    ).await.unwrap().get(0);
    let token = signed_token(owner, &email, "user", version);
    let invalid = put_key(key, &token, serde_json::json!({"rate_limit_5h":-1})).await;
    let partial = put_key(key, &token, serde_json::json!({"rate_limit_5h":8})).await;
    let updated = put_key(
        key,
        &token,
        serde_json::json!({
            "rate_limit_5h": 8,
            "rate_limit_1d": 9,
            "rate_limit_7d": 10,
            "reset_rate_limit_usage": true,
        }),
    )
    .await;
    let row = f.db.query_one(
        "SELECT rate_limit_5h::float8,rate_limit_1d::float8,rate_limit_7d::float8,usage_5h::float8,usage_1d::float8,usage_7d::float8,window_5h_start IS NULL,window_1d_start IS NULL,window_7d_start IS NULL FROM public.api_keys WHERE id=$1",
        &[&key],
    ).await.unwrap();
    let audits: i64 = f.db.query_one("SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND action='keys.update'", &[&owner]).await.unwrap().get(0);
    let invalidations: i64 = f.db.query_one("SELECT count(*) FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap().get(0);
    f.db.execute("DELETE FROM public.api_keys WHERE id=$1", &[&key])
        .await
        .unwrap();
    f.db.execute("DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=$1",
        &[&owner],
    )
    .await
    .unwrap();
    f.cleanup().await;
    assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
    assert_eq!(partial.0, StatusCode::OK);
    assert_eq!(partial.1["data"]["rate_limit_5h"], 8.0);
    assert_eq!(partial.1["data"]["rate_limit_1d"], 5.0);
    assert_eq!(partial.1["data"]["rate_limit_7d"], 6.0);
    assert_eq!(partial.1["data"]["usage_5h"], 1.0);
    assert!(!partial.1["data"]["window_5h_start"].is_null());
    assert_eq!(updated.0, StatusCode::OK);
    assert_eq!(updated.1["data"]["rate_limit_5h"], 8.0);
    assert_eq!(updated.1["data"]["rate_limit_1d"], 9.0);
    assert_eq!(updated.1["data"]["rate_limit_7d"], 10.0);
    assert_eq!(updated.1["data"]["usage_5h"], 0.0);
    assert_eq!(row.get::<_, f64>(0), 8.0);
    assert_eq!(row.get::<_, f64>(1), 9.0);
    assert_eq!(row.get::<_, f64>(2), 10.0);
    assert_eq!(row.get::<_, f64>(3), 0.0);
    assert_eq!(row.get::<_, f64>(4), 0.0);
    assert_eq!(row.get::<_, f64>(5), 0.0);
    assert!(row.get::<_, bool>(6) && row.get::<_, bool>(7) && row.get::<_, bool>(8));
    assert_eq!(audits, 2);
    assert_eq!(invalidations, 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn key_rebinding_enforces_group_permissions_before_mutating() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, foreign_email, foreign_version) = f.user("user").await;
    let groups: Vec<i64> = f.db.query("INSERT INTO public.groups(name,is_exclusive,status,subscription_type) VALUES ($1::text||'-public',false,'active','standard'),($1::text||'-private',true,'active','standard'),($1::text||'-inactive',false,'inactive','standard'),($1::text||'-subscription',false,'active','subscription') RETURNING id", &[&f.prefix]).await.unwrap().iter().map(|row| row.get(0)).collect();
    let (public, private, inactive, subscription) = (groups[0], groups[1], groups[2], groups[3]);
    let secret = format!("synthetic-rebind-{}", f.prefix);
    let key: i64 = f.db.query_one("INSERT INTO public.api_keys(user_id,key,name,group_id) VALUES($1,$2,'Original',$3) RETURNING id", &[&owner,&secret,&public]).await.unwrap().get(0);
    let token = signed_token(owner, &email, "user", version);
    let foreign = signed_token(other, &foreign_email, "user", foreign_version);
    let deny_foreign = put_key(key, &foreign, serde_json::json!({"group_id":private})).await;
    let deny_private = put_key(
        key,
        &token,
        serde_json::json!({"group_id":private,"name":"Must not change"}),
    )
    .await;
    let deny_inactive = put_key(key, &token, serde_json::json!({"group_id":inactive})).await;
    let deny_subscription =
        put_key(key, &token, serde_json::json!({"group_id":subscription})).await;
    let missing = put_key(key, &token, serde_json::json!({"group_id":0})).await;
    f.db.execute(
        "INSERT INTO public.user_allowed_groups(user_id,group_id) VALUES($1,$2)",
        &[&owner, &private],
    )
    .await
    .unwrap();
    let bound = put_key(key, &token, serde_json::json!({"group_id":private,"ip_whitelist":[],"ip_blacklist":[],"rate_limit_5h":0,"rate_limit_1d":0,"rate_limit_7d":0})).await;
    let unchanged = put_key(key, &token, serde_json::json!({"group_id":null})).await;
    f.db.execute(
        "UPDATE public.users SET restrict_public_groups=true WHERE id=$1",
        &[&owner],
    )
    .await
    .unwrap();
    let deny_public = put_key(key, &token, serde_json::json!({"group_id":public})).await;
    let row =
        f.db.query_one(
            "SELECT group_id,name FROM public.api_keys WHERE id=$1",
            &[&key],
        )
        .await
        .unwrap();
    let audits: i64 = f.db.query_one("SELECT count(*) FROM public.audit_logs WHERE actor_user_id IN ($1,$2) AND action='keys.update'", &[&owner,&other]).await.unwrap().get(0);
    let events: i64 = f.db.query_one("SELECT count(*) FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap().get(0);
    f.db.execute("DELETE FROM public.api_keys WHERE id=$1", &[&key])
        .await
        .unwrap();
    f.db.execute("DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key=encode(sha256(convert_to($1,'UTF8')),'hex')", &[&secret]).await.unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();
    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();
    assert_eq!(bound.0, StatusCode::OK);
    assert_eq!(bound.1["data"]["group_id"], private);
    assert_eq!(unchanged.1["data"]["group_id"], private);
    assert_eq!(deny_foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(deny_foreign.1["reason"], "API_KEY_NOT_FOUND");
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(missing.1["reason"], "GROUP_NOT_FOUND");
    for denied in [deny_private, deny_inactive, deny_public, deny_subscription] {
        assert_eq!(denied.0, StatusCode::FORBIDDEN);
        assert_eq!(denied.1["reason"], "GROUP_NOT_ALLOWED");
    }
    assert_eq!(row.get::<_, i64>(0), private);
    assert_eq!(row.get::<_, String>(1), "Original");
    assert_eq!(audits, 2);
    assert_eq!(events, 2);
}

async fn usage_dependencies(f: &mut Fixture, user_id: i64, index: usize) -> (i64, i64) {
    let account = f
        .db
        .query_one(
            "INSERT INTO public.accounts(name,platform,type) VALUES($1,'openai','apikey') RETURNING id",
            &[&format!("{}-usage-account-{index}", f.prefix)],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    f.accounts.push(account);
    let key =
        f.db.query_one(
            "INSERT INTO public.api_keys(user_id,key,name) VALUES($1,$2,$3) RETURNING id",
            &[
                &user_id,
                &format!("sk-usage-{}-{index}", f.prefix),
                &format!("usage-key-{index}"),
            ],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    (key, account)
}

async fn insert_usage(
    f: &Fixture,
    user_id: i64,
    api_key_id: i64,
    account_id: i64,
    model: &str,
    age_minutes: f64,
) {
    f.db.execute(
        "INSERT INTO public.usage_logs(user_id,api_key_id,account_id,request_id,model,requested_model,upstream_model,input_tokens,output_tokens,total_cost,actual_cost,stream,created_at,account_rate_multiplier) VALUES($1,$2,$3,$4,$5,$5,'private-upstream-model',11,7,0.25,0.2,true,date_trunc('second',NOW())-($6 * INTERVAL '1 minute')+INTERVAL '123400 microseconds',8.5)",
        &[&user_id,&api_key_id,&account_id,&format!("request-{model}"),&model,&age_minutes],
    ).await.unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_list_is_paginated_and_scoped_to_authenticated_user() {
    let mut f = Fixture::new().await;
    let (owner, owner_email, owner_version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &owner_email, "user", owner_version);
    let (owner_key, owner_account) = usage_dependencies(&mut f, owner, 0).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 1).await;
    insert_usage(&f, owner, owner_key, owner_account, "owned-old", 2.0).await;
    insert_usage(&f, owner, owner_key, owner_account, "owned-middle", 1.0).await;
    insert_usage(&f, owner, owner_key, owner_account, "owned-new", 0.0).await;
    insert_usage(&f, other, other_key, other_account, "foreign-secret", -1.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET model='mapped-middle' WHERE request_id='request-owned-middle'",
        &[],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.usage_logs SET requested_model='' WHERE request_id='request-owned-old'",
        &[],
    )
    .await
    .unwrap();

    let (status, defaults) = get("/api/v1/usage", &token).await;
    assert_eq!(status, StatusCode::OK, "{defaults}");
    assert_eq!(defaults["data"]["page"], 1);
    assert_eq!(defaults["data"]["page_size"], 20);
    assert_eq!(defaults["data"]["items"].as_array().unwrap().len(), 3);

    let (status, body) = get("/api/v1/usage?page=1&page_size=2", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["code"], 0);
    assert_eq!(body["data"]["total"], 3);
    assert_eq!(body["data"]["page"], 1);
    assert_eq!(body["data"]["page_size"], 2);
    assert_eq!(body["data"]["pages"], 2);
    let items = body["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["model"], "owned-new");
    assert_eq!(items[1]["model"], "owned-middle");
    assert!(
        items[1]["created_at"].as_str().unwrap().ends_with(".1234Z"),
        "Go's RFC3339Nano timestamp should trim trailing fractional zeros"
    );
    assert!(!body.to_string().contains("foreign-secret"));
    assert!(items.iter().all(|item| item["user_id"] == owner));
    assert!(
        items
            .iter()
            .all(|item| item.get("upstream_model").is_none())
    );
    assert!(
        items
            .iter()
            .all(|item| item.get("account_rate_multiplier").is_none())
    );

    let (status, requested_model) = get("/api/v1/usage?model=owned-middle", &token).await;
    assert_eq!(status, StatusCode::OK, "{requested_model}");
    assert_eq!(requested_model["data"]["total"], 1);
    assert_eq!(requested_model["data"]["items"][0]["model"], "owned-middle");
    let (status, mapped_model) = get("/api/v1/usage?model=mapped-middle", &token).await;
    assert_eq!(status, StatusCode::OK, "{mapped_model}");
    assert_eq!(mapped_model["data"]["total"], 0);
    let (status, foreign_model) = get("/api/v1/usage?model=foreign-secret", &token).await;
    assert_eq!(status, StatusCode::OK, "{foreign_model}");
    assert_eq!(foreign_model["data"]["total"], 0);
    let (status, raw_fallback) = get("/api/v1/usage?model=owned-old", &token).await;
    assert_eq!(status, StatusCode::OK, "{raw_fallback}");
    assert_eq!(raw_fallback["data"]["total"], 1);
    assert_eq!(raw_fallback["data"]["items"][0]["model"], "owned-old");

    let (status, page_two) = get("/api/v1/usage?page=2&page_size=2", &token).await;
    assert_eq!(status, StatusCode::OK, "{page_two}");
    assert_eq!(page_two["data"]["items"][0]["model"], "owned-old");
    assert!(page_two["data"]["items"][1].is_null());

    let (status, limit_alias) = get("/api/v1/usage?limit=2", &token).await;
    assert_eq!(status, StatusCode::OK, "{limit_alias}");
    assert_eq!(limit_alias["data"]["page_size"], 2);

    let (status, own_key_usage) =
        get(&format!("/api/v1/usage?api_key_id={owner_key}"), &token).await;
    assert_eq!(status, StatusCode::OK, "{own_key_usage}");
    assert_eq!(own_key_usage["data"]["total"], 3);
    assert!(
        own_key_usage["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["api_key_id"] == owner_key)
    );

    let (status, combined) = get(
        &format!("/api/v1/usage?api_key_id={owner_key}&model=owned-middle"),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{combined}");
    assert_eq!(combined["data"]["total"], 1);
    assert_eq!(combined["data"]["items"][0]["model"], "owned-middle");

    let (status, foreign_key) = get(&format!("/api/v1/usage?api_key_id={other_key}"), &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{foreign_key}");
    assert_eq!(
        foreign_key["message"],
        "Not authorized to access this API key's usage records"
    );

    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&owner_key],
    )
    .await
    .unwrap();
    let (status, deleted_key) = get(&format!("/api/v1/usage?api_key_id={owner_key}"), &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{deleted_key}");
    assert_eq!(deleted_key["reason"], "API_KEY_NOT_FOUND");

    let (status, missing_key) = get("/api/v1/usage?api_key_id=9223372036854775807", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_key}");
    assert_eq!(missing_key["reason"], "API_KEY_NOT_FOUND");

    let (status, malformed_key) = get("/api/v1/usage?api_key_id=not-an-id", &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{malformed_key}");
    assert_eq!(malformed_key["message"], "Invalid api_key_id");

    let (status, unsupported) = get("/api/v1/usage?period=today", &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{unsupported}");
    assert_eq!(
        unsupported["message"],
        "Usage query filter is not supported yet"
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_group_filter_keeps_only_the_users_rows_in_a_shared_group() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (owner_key, owner_account) = usage_dependencies(&mut f, owner, 0).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 1).await;
    let group_id: i64 =
        f.db.query_one(
            "INSERT INTO public.groups(name, is_exclusive) VALUES($1, true) RETURNING id",
            &[&format!("{}-usage-group", f.prefix)],
        )
        .await
        .unwrap()
        .get(0);
    insert_usage(&f, owner, owner_key, owner_account, "grouped", 1.0).await;
    insert_usage(&f, owner, owner_key, owner_account, "ungrouped", 0.0).await;
    insert_usage(&f, other, other_key, other_account, "foreign-grouped", 0.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET group_id=$1 WHERE api_key_id=ANY($2) AND model IN ('grouped', 'foreign-grouped')",
        &[&group_id, &[owner_key, other_key].as_slice()],
    ).await.unwrap();

    let (filtered_status, filtered) = get(
        &format!("/api/v1/usage?group_id=%20%2B{group_id}%20&page_size=1"),
        &token,
    )
    .await;
    let (combined_status, combined) = get(
        &format!("/api/v1/usage?group_id={group_id}&api_key_id={owner_key}&model=ungrouped"),
        &token,
    )
    .await;
    let (missing_status, missing) = get("/api/v1/usage?group_id=9223372036854775807", &token).await;
    let (nonpositive_status, nonpositive) = get("/api/v1/usage?group_id=-1", &token).await;
    let (invalid_status, invalid) = get("/api/v1/usage?group_id=9223372036854775808", &token).await;

    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=$1", &[&group_id])
        .await
        .unwrap();

    assert_eq!(filtered_status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["data"]["total"], 1);
    let items = filtered["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["user_id"], owner);
    assert_eq!(items[0]["group_id"], group_id);
    assert_eq!(items[0]["model"], "grouped");
    assert_eq!(combined_status, StatusCode::OK, "{combined}");
    assert_eq!(combined["data"]["total"], 0);
    assert_eq!(combined["data"]["items"], serde_json::json!([]));
    assert_eq!(missing_status, StatusCode::OK, "{missing}");
    assert_eq!(missing["data"]["total"], 0);
    assert_eq!(nonpositive_status, StatusCode::OK, "{nonpositive}");
    assert_eq!(nonpositive["data"]["total"], 2);
    assert_eq!(invalid_status, StatusCode::BAD_REQUEST, "{invalid}");
    assert_eq!(
        invalid,
        serde_json::json!({"code":400,"message":"Invalid group_id"})
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_date_timezone_and_sort_follow_go_list_contract() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let rows = [
        ("before", "before", "2026-05-31T15:59:59Z"),
        ("start-storage", "a-sort", "2026-05-31T16:00:00Z"),
        ("empty-storage", "", "2026-06-01T03:00:00Z"),
        ("middle-storage", "m-sort", "2026-06-01T03:00:00Z"),
        ("end", "end", "2026-06-01T16:00:00Z"),
        ("dst-start", "dst-start", "2026-03-08T05:00:00Z"),
        ("dst-inner", "dst-inner", "2026-03-09T03:59:59Z"),
        ("dst-end", "dst-end", "2026-03-09T04:00:00Z"),
    ];
    for (model, requested, created_at) in rows {
        f.db.execute(
            "INSERT INTO public.usage_logs(user_id,api_key_id,account_id,model,requested_model,created_at,request_type,stream,billing_type) VALUES($1,$2,$3,$4,$5,$6::text::timestamptz,0,false,0)",
            &[&owner, &key, &account, &model, &requested, &created_at],
        ).await.unwrap();
    }
    let checks: &[(&str, &[&str])] = &[
        (
            "start_date=2026-06-01&end_date=2026-06-01",
            &["m-sort", "empty-storage", "a-sort"],
        ),
        (
            "start_date=2026-06-01&end_date=2026-06-01&timezone=Asia%2FShanghai&sort_by=model&sort_order=ASC",
            &["a-sort", "empty-storage", "m-sort"],
        ),
        (
            "start_date=2026-06-01&end_date=2026-06-01&sort_by=model&sort_order=sideways",
            &["m-sort", "empty-storage", "a-sort"],
        ),
        (
            "start_date=2026-06-01&end_date=2026-06-01&sort_by=unsupported&sort_order=ASC",
            &["a-sort", "empty-storage", "m-sort"],
        ),
        (
            "start_date=2026-06-01&end_date=2026-06-01&timezone=Not%2FAZone",
            &["m-sort", "empty-storage", "a-sort"],
        ),
        (
            "start_date=2026-03-08&end_date=2026-03-08&timezone=America%2FNew_York",
            &["dst-inner", "dst-start"],
        ),
    ];
    let mut responses = Vec::new();
    for &(query, expected) in checks {
        responses.push((
            query,
            expected,
            get(&format!("/api/v1/usage?{query}"), &token).await,
        ));
    }
    let invalid = [
        (
            "start_date=2026-6-1",
            "Invalid start_date format, use YYYY-MM-DD",
        ),
        (
            "end_date=2026-02-30",
            "Invalid end_date format, use YYYY-MM-DD",
        ),
    ];
    let mut invalid_responses = Vec::new();
    for (query, message) in invalid {
        invalid_responses.push((
            query,
            message,
            get(&format!("/api/v1/usage?{query}"), &token).await,
        ));
    }
    f.cleanup().await;

    for (query, expected, (status, body)) in responses {
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        assert_eq!(body["data"]["total"], expected.len(), "{query}");
        let actual = body["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["model"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(actual, expected, "{query}");
    }
    for (query, message, (status, body)) in invalid_responses {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["message"], message, "{query}");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_list_projects_regular_user_scalar_dto_without_admin_fields() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    insert_usage(&f, owner, key, account, "dto-legacy", 0.0).await;
    insert_usage(&f, owner, key, account, "dto-explicit", 1.0).await;
    insert_usage(&f, owner, key, account, "dto-historical", 0.0).await;
    f.db.execute(
        r#"UPDATE public.usage_logs SET request_id=NULL, model='mapped-storage-model',
            requested_model='client-model', input_tokens=101, output_tokens=23,
            cache_creation_tokens=7, cache_read_tokens=5, cache_creation_5m_tokens=2,
            cache_creation_1h_tokens=3, cache_creation_30m_tokens=4, cache_creation_12h_tokens=5,
            input_cost=0.11, output_cost=0.22, cache_creation_cost=0.03, cache_read_cost=0.04,
            total_cost=0.40, actual_cost=0.35, rate_multiplier=1.25, billing_type=1,
            request_type=0, stream=true, openai_ws_mode=false, native_compaction_v2=true,
            duration_ms=41, first_token_ms=17, user_agent='dto-agent', ip_address='192.0.2.14',
            image_count=1, image_size='1K', image_input_size='512x512', image_output_size='1024x1024',
            image_input_tokens=8, image_input_cost=0.08, image_output_tokens=9, image_output_cost=0.09,
            image_size_source='output', image_size_breakdown='{"1K":1}'::jsonb,
            service_tier='priority', reasoning_effort='xhigh', requested_reasoning_effort=' high ',
            inbound_endpoint='/v1/chat/completions', upstream_endpoint='/v1/responses',
            cache_ttl_overridden=true, long_context_billing_applied=true, session_id='session-dto',
            billing_mode='image', upstream_model='private-upstream-model',
            upstream_response_model='private-response-model', upstream_model_mismatch=true,
            upstream_request_id='private-upstream-request', billing_tier='private-tier',
            account_stats_cost=0.99 WHERE user_id=$1 AND request_id='request-dto-legacy'"#,
        &[&owner],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.usage_logs SET request_type=1, stream=true, openai_ws_mode=true, \
         image_size_breakdown='{}'::jsonb WHERE user_id=$1 AND request_id='request-dto-explicit'",
        &[&owner],
    )
    .await
    .unwrap();
    f.db.execute(
        r#"UPDATE public.usage_logs SET model='stored', requested_model=' client-padded ',
           image_count=NULL, image_size_breakdown='{"1K":"bad"}'::jsonb,
           reasoning_effort='medium', requested_reasoning_effort=' ', openai_ws_mode=true
           WHERE user_id=$1 AND request_id='request-dto-historical'"#,
        &[&owner],
    )
    .await
    .unwrap();

    let (status, body) = get("/api/v1/usage", &token).await;
    f.cleanup().await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let legacy = items
        .iter()
        .find(|item| item["model"] == "client-model")
        .unwrap();
    assert_eq!(legacy["request_id"], "");
    assert_eq!(legacy["request_type"], "stream");
    assert_eq!(legacy["input_tokens"], 101);
    assert_eq!(legacy["output_tokens"], 23);
    assert_eq!(legacy["cache_creation_tokens"], 7);
    assert_eq!(legacy["cache_read_tokens"], 5);
    assert_eq!(legacy["input_cost"], 0.11);
    assert_eq!(legacy["output_cost"], 0.22);
    assert_eq!(legacy["cache_creation_cost"], 0.03);
    assert_eq!(legacy["cache_read_cost"], 0.04);
    assert_eq!(legacy["total_cost"], 0.4);
    assert_eq!(legacy["actual_cost"], 0.35);
    assert_eq!(legacy["rate_multiplier"], 1.25);
    assert_eq!(legacy["billing_type"], 1);
    assert_eq!(legacy["duration_ms"], 41);
    assert_eq!(legacy["image_size"], "1K");
    assert_eq!(legacy["image_input_cost"], 0.08);
    assert_eq!(legacy["image_output_cost"], 0.09);
    assert_eq!(legacy["stream"], true);
    assert_eq!(legacy["openai_ws_mode"], false);
    assert_eq!(legacy["native_compaction_v2"], true);
    assert_eq!(legacy["first_token_ms"], 17);
    assert_eq!(legacy["cache_creation_5m_tokens"], 2);
    assert_eq!(legacy["cache_creation_1h_tokens"], 3);
    assert_eq!(legacy["cache_creation_30m_tokens"], 4);
    assert_eq!(legacy["cache_creation_12h_tokens"], 5);
    assert_eq!(legacy["long_context_billing_applied"], true);
    assert_eq!(legacy["image_count"], 1);
    assert_eq!(legacy["image_input_size"], "512x512");
    assert_eq!(legacy["image_output_size"], "1024x1024");
    assert_eq!(legacy["image_input_tokens"], 8);
    assert_eq!(legacy["image_output_tokens"], 9);
    assert_eq!(legacy["image_size_source"], "output");
    assert_eq!(legacy["image_size_breakdown"], serde_json::json!({"1K": 1}));
    assert_eq!(legacy["media_type"], serde_json::Value::Null);
    assert_eq!(legacy["service_tier"], "priority");
    assert_eq!(legacy["reasoning_effort"], "high");
    assert_eq!(legacy["inbound_endpoint"], "/v1/chat/completions");
    assert_eq!(legacy["user_agent"], "dto-agent");
    assert_eq!(legacy["ip_address"], "192.0.2.14");
    assert_eq!(legacy["session_id"], "session-dto");
    assert_eq!(legacy["cache_ttl_overridden"], true);
    assert_eq!(legacy["billing_mode"], "image");
    assert_eq!(legacy["group_id"], serde_json::Value::Null);
    assert_eq!(legacy["subscription_id"], serde_json::Value::Null);
    for required_nullable in ["group_id", "subscription_id", "media_type"] {
        assert!(
            legacy.get(required_nullable).is_some(),
            "{required_nullable}"
        );
    }
    for private_field in [
        "response_model",
        "upstream_endpoint",
        "upstream_model",
        "upstream_response_model",
        "upstream_model_mismatch",
        "upstream_request_id",
        "billing_tier",
        "account_rate_multiplier",
        "account_stats_cost",
        "channel_id",
        "model_mapping_chain",
    ] {
        assert!(
            legacy.get(private_field).is_none(),
            "{private_field}: {legacy}"
        );
    }
    let explicit = items
        .iter()
        .find(|item| item["request_id"] == "request-dto-explicit")
        .unwrap();
    assert_eq!(explicit["request_type"], "sync");
    assert_eq!(explicit["stream"], false);
    assert_eq!(explicit["openai_ws_mode"], false);
    let historical = items
        .iter()
        .find(|item| item["request_id"] == "request-dto-historical")
        .unwrap();
    assert_eq!(historical["image_size_breakdown"], serde_json::Value::Null);
    assert_eq!(historical["image_count"], 0);
    assert_eq!(historical["model"], " client-padded ");
    assert_eq!(historical["reasoning_effort"], "medium");
    assert_eq!(historical["request_type"], "ws_v2");
    assert_eq!(historical["openai_ws_mode"], true);
    assert_eq!(historical["stream"], true);
    for required_nullable in [
        "group_id",
        "subscription_id",
        "duration_ms",
        "first_token_ms",
        "image_size",
        "image_input_size",
        "image_output_size",
        "image_size_source",
        "image_size_breakdown",
        "media_type",
        "user_agent",
    ] {
        assert!(
            explicit.get(required_nullable).is_some(),
            "{required_nullable}"
        );
        assert_eq!(
            explicit[required_nullable],
            serde_json::Value::Null,
            "{required_nullable}"
        );
    }
    for omitted in [
        "service_tier",
        "reasoning_effort",
        "inbound_endpoint",
        "ip_address",
        "session_id",
        "billing_mode",
    ] {
        assert!(explicit.get(omitted).is_none(), "{omitted}");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_list_embeds_the_authenticated_user_shallow_dto_without_admin_notes() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    insert_usage(&f, owner, key, account, "dto-user", 0.0).await;
    f.db.execute(
        "UPDATE public.users SET username='visible-name', notes='admin-only-note', balance=23.75, frozen_balance=1.25, concurrency=9, balance_notify_enabled=false, balance_notify_threshold_type='percentage', balance_notify_threshold=0.75, balance_notify_extra_emails='[{\"email\":\"notify@example.invalid\",\"disabled\":false,\"verified\":true}]', total_recharged=17.5, rpm_limit=88 WHERE id=$1",
        &[&owner],
    )
    .await
    .unwrap();

    let (status, body) = get("/api/v1/usage", &token).await;
    f.cleanup().await;

    assert_eq!(status, StatusCode::OK, "{body}");
    let item = &body["data"]["items"][0];
    assert_eq!(item["user"]["id"], owner);
    assert_eq!(item["user"]["email"], email);
    assert_eq!(item["user"]["username"], "visible-name");
    assert_eq!(item["user"]["role"], "user");
    assert_eq!(item["user"]["balance"], 23.75);
    assert_eq!(item["user"]["frozen_balance"], 1.25);
    assert_eq!(item["user"]["concurrency"], 9);
    assert_eq!(item["user"]["status"], "active");
    assert!(item["user"].get("allowed_groups").unwrap().is_null());
    assert_eq!(item["user"]["balance_notify_enabled"], false);
    assert_eq!(item["user"]["balance_notify_threshold_type"], "percentage");
    assert_eq!(item["user"]["balance_notify_threshold"], 0.75);
    assert_eq!(
        item["user"]["balance_notify_extra_emails"][0]["email"],
        "notify@example.invalid"
    );
    assert_eq!(item["user"]["total_recharged"], 17.5);
    assert_eq!(item["user"]["rpm_limit"], 88);
    for private_field in [
        "password_hash",
        "notes",
        "totp_secret_encrypted",
        "totp_enabled",
        "restrict_public_groups",
    ] {
        assert!(
            item["user"].get(private_field).is_none(),
            "{private_field}: {item}"
        );
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_list_embeds_owned_api_key_group_subscription_and_gated_response_model() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (other, _, _) = f.user("user").await;
    let (foreign_key, _) = usage_dependencies(&mut f, other, 1).await;
    let (deleted_key, _) = usage_dependencies(&mut f, owner, 2).await;
    let groups: Vec<i64> = f
        .db
        .query(
            "INSERT INTO public.groups(name,description,i18n) VALUES($1,'base description','{\"zh\":{\"name\":\"本地分组\",\"description\":\"本地说明\"}}'::jsonb),($2,'key group description','{}'::jsonb) RETURNING id",
            &[&format!("{}-usage-group", f.prefix), &format!("{}-key-group", f.prefix)],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let (usage_group, key_group) = (groups[0], groups[1]);
    f.db.execute(
        "UPDATE public.api_keys SET group_id=$2, quota=15.0, quota_used=2.5 WHERE id=$1",
        &[&key, &key_group],
    )
    .await
    .unwrap();
    let subscription: i64 = f
        .db
        .query_one(
            "INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at,status,daily_usage_usd,weekly_usage_usd,monthly_usage_usd,notes) VALUES($1,$2,NOW()-INTERVAL '1 day',NOW()+INTERVAL '30 days','active',0.1,0.2,0.3,'admin-only-subscription-note') RETURNING id",
            &[&owner, &usage_group],
        )
        .await
        .unwrap()
        .get(0);
    let foreign_subscription: i64 = f
        .db
        .query_one(
            "INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at) VALUES($1,$2,NOW(),NOW()+INTERVAL '30 days') RETURNING id",
            &[&other, &usage_group],
        )
        .await
        .unwrap()
        .get(0);
    let enabled_channel: i64 = f
        .db
        .query_one(
            "INSERT INTO public.channels(name,features_config) VALUES($1,'{\"expose_response_model\":true}'::jsonb) RETURNING id",
            &[&format!("{}-usage-channel-on", f.prefix)],
        )
        .await
        .unwrap()
        .get(0);
    let disabled_channel: i64 = f
        .db
        .query_one(
            "INSERT INTO public.channels(name,features_config) VALUES($1,'{\"expose_response_model\":false}'::jsonb) RETURNING id",
            &[&format!("{}-usage-channel-off", f.prefix)],
        )
        .await
        .unwrap()
        .get(0);
    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&deleted_key],
    )
    .await
    .unwrap();
    insert_usage(&f, owner, key, account, "relation-enabled", 0.0).await;
    insert_usage(&f, owner, key, account, "relation-disabled", 1.0).await;
    insert_usage(&f, owner, foreign_key, account, "relation-foreign", 2.0).await;
    insert_usage(&f, owner, deleted_key, account, "relation-deleted", 3.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET subscription_id=$2 WHERE user_id=$1 AND model='relation-foreign'",
        &[&owner, &foreign_subscription],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.usage_logs SET group_id=$2,subscription_id=$3,channel_id=$4,upstream_model='private-mapped-model',upstream_response_model='final-visible-model',model_mapping_chain='private-mapping-chain' WHERE request_id=$1",
        &[&"request-relation-enabled", &usage_group, &subscription, &enabled_channel],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.usage_logs SET channel_id=$2,upstream_response_model='private-disabled-model' WHERE request_id=$1",
        &[&"request-relation-disabled", &disabled_channel],
    )
    .await
    .unwrap();

    let string_flag_channel: i64 = f
        .db
        .query_one(
            "INSERT INTO public.channels(name,features_config) VALUES($1,'{\"expose_response_model\":\"true\"}'::jsonb) RETURNING id",
            &[&format!("{}-usage-channel-string", f.prefix)],
        )
        .await
        .unwrap()
        .get(0);
    for model in [
        "relation-upstream",
        "relation-raw",
        "relation-same",
        "relation-string",
    ] {
        insert_usage(&f, owner, key, account, model, 4.0).await;
    }
    f.db.execute(
        "UPDATE public.usage_logs SET channel_id=$2, model='raw-response', upstream_model=CASE WHEN requested_model='relation-upstream' THEN '  mapped-response  ' END, upstream_response_model=CASE WHEN requested_model='relation-same' THEN ' relation-same ' ELSE E'\t ' END WHERE user_id=$1 AND requested_model IN ('relation-upstream','relation-raw','relation-same')",
        &[&owner, &enabled_channel],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.usage_logs SET channel_id=$2 WHERE user_id=$1 AND model='relation-string'",
        &[&owner, &string_flag_channel],
    )
    .await
    .unwrap();

    let (status, body) = get_in_language("/api/v1/usage", &token, "zh-CN, en;q=0.5").await;
    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();
    f.db.execute(
        "DELETE FROM public.channels WHERE id=ANY($1)",
        &[&[enabled_channel, disabled_channel, string_flag_channel].as_slice()],
    )
    .await
    .unwrap();

    assert_eq!(status, StatusCode::OK, "usage list envelope status");
    let items = body["data"]["items"].as_array().unwrap();
    let enabled = items
        .iter()
        .find(|item| item["model"] == "relation-enabled")
        .unwrap();
    assert_eq!(enabled["api_key"]["id"], key);
    assert_eq!(enabled["api_key"]["user_id"], owner);
    assert_eq!(
        enabled["api_key"]["key"],
        format!("sk-usage-{}-0", f.prefix)
    );
    assert_eq!(enabled["api_key"]["name"], "usage-key-0");
    assert_eq!(enabled["api_key"]["group_id"], key_group);
    assert_eq!(enabled["api_key"]["quota"], 15.0);
    assert_eq!(enabled["api_key"]["quota_used"], 2.5);
    assert!(enabled["api_key"].get("user").is_none());
    assert!(enabled["api_key"].get("group").is_none());
    assert_eq!(enabled["group"]["id"], usage_group);
    assert_eq!(enabled["group"]["name"], "本地分组");
    assert_eq!(enabled["group"]["description"], "本地说明");
    assert!(enabled["group"].get("i18n").is_none());
    assert!(enabled["group"].get("model_routing").is_none());
    assert!(enabled["group"].get("profit_control_enabled").is_none());
    assert_eq!(enabled["subscription"]["id"], subscription);
    assert_eq!(enabled["subscription"]["user_id"], owner);
    assert_eq!(enabled["subscription"]["group_id"], usage_group);
    assert_eq!(enabled["subscription"]["daily_usage_usd"], 0.1);
    assert!(enabled["subscription"].get("notes").is_none());
    assert!(enabled["subscription"].get("assigned_by").is_none());
    assert!(enabled["subscription"].get("group").is_none());
    assert_eq!(enabled["response_model"], "final-visible-model");
    assert!(enabled.get("upstream_model").is_none());
    assert!(enabled.get("upstream_response_model").is_none());
    assert!(enabled.get("model_mapping_chain").is_none());

    let disabled = items
        .iter()
        .find(|item| item["model"] == "relation-disabled")
        .unwrap();
    assert!(disabled.get("response_model").is_none());
    assert!(disabled.get("group").is_none());
    assert!(disabled.get("subscription").is_none());
    for (model, response_model) in [
        ("relation-upstream", Some("mapped-response")),
        ("relation-raw", Some("raw-response")),
        ("relation-same", None),
        ("relation-string", None),
    ] {
        let item = items.iter().find(|item| item["model"] == model).unwrap();
        assert_eq!(
            item.get("response_model")
                .and_then(serde_json::Value::as_str),
            response_model,
            "{model}"
        );
        assert_eq!(
            item.get("response_model").is_some(),
            response_model.is_some(),
            "{model}"
        );
    }
    for model in ["relation-foreign", "relation-deleted"] {
        let item = items.iter().find(|item| item["model"] == model).unwrap();
        assert!(item.get("api_key").is_none(), "{model}");
        assert!(item.get("subscription").is_none(), "{model}");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_detail_returns_only_the_owned_row_or_the_go_error_envelope() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 1).await;
    insert_usage(&f, owner, key, account, "detail-owned", 0.0).await;
    insert_usage(&f, other, other_key, other_account, "detail-foreign", 0.0).await;
    let channel: i64 = f.db.query_one(
        "INSERT INTO public.channels(name,features_config) VALUES($1,'{\"expose_response_model\":true}'::jsonb) RETURNING id",
        &[&format!("{}-usage-detail",f.prefix)],
    ).await.unwrap().get(0);
    let id: i64 = f.db.query_one(
        "UPDATE public.usage_logs SET channel_id=$2,upstream_response_model=' final-detail-model ',model_mapping_chain='private-detail-chain' WHERE user_id=$1 RETURNING id",
        &[&owner, &channel],
    ).await.unwrap().get(0);
    let other_id: i64 =
        f.db.query_one(
            "SELECT id FROM public.usage_logs WHERE user_id=$1",
            &[&other],
        )
        .await
        .unwrap()
        .get(0);

    let (status, body) = get(&format!("/api/v1/usage/{id}"), &token).await;
    let missing = get("/api/v1/usage/9223372036854775807", &token).await;
    let foreign = get(&format!("/api/v1/usage/{other_id}"), &token).await;
    let bad = get("/api/v1/usage/9223372036854775808", &token).await;
    let zero = get("/api/v1/usage/0", &token).await;
    f.cleanup().await;
    f.db.execute("DELETE FROM public.channels WHERE id=$1", &[&channel])
        .await
        .unwrap();

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["code"], 0);
    assert_eq!(body["message"], "success");
    let item = &body["data"];
    assert_eq!(item["id"], id);
    assert_eq!(item["user_id"], owner);
    assert_eq!(item["api_key_id"], key);
    assert_eq!(item["model"], "detail-owned");
    assert_eq!(item["response_model"], "final-detail-model");
    assert_eq!(item["input_tokens"], 11);
    assert_eq!(item["actual_cost"], 0.2);
    for field in [
        "user",
        "api_key",
        "group",
        "subscription",
        "channel_id",
        "upstream_response_model",
        "model_mapping_chain",
        "account_rate_multiplier",
    ] {
        assert!(item.get(field).is_none(), "{field}");
    }
    assert_eq!(
        foreign,
        (
            StatusCode::FORBIDDEN,
            serde_json::json!({"code":403,"message":"Not authorized to access this record"})
        )
    );
    assert_eq!(
        missing,
        (
            StatusCode::NOT_FOUND,
            serde_json::json!({"code":404,"message":"usage log not found","reason":"USAGE_LOG_NOT_FOUND"})
        )
    );
    assert_eq!(zero, missing);
    assert_eq!(
        bad,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid usage ID"})
        )
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_stats_aggregates_owned_rows_with_go_dates_and_public_endpoints() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 1).await;
    for name in [
        "stats-main",
        "stats-second",
        "stats-unknown",
        "stats-before",
        "stats-after",
        "stats-recent",
        "stats-future",
    ] {
        insert_usage(&f, owner, key, account, name, 0.0).await;
    }
    insert_usage(&f, other, other_key, other_account, "stats-other", 0.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET created_at=CASE requested_model
           WHEN 'stats-before' THEN '2026-01-05 07:59:59+00'::timestamptz
           WHEN 'stats-after' THEN '2026-01-06 08:00:00+00'::timestamptz
           WHEN 'stats-recent' THEN NOW()-INTERVAL '2 days'
           WHEN 'stats-future' THEN NOW()+INTERVAL '1 hour'
           ELSE '2026-01-05 08:00:00+00'::timestamptz END,
         inbound_endpoint=CASE requested_model WHEN 'stats-unknown' THEN '   ' ELSE ' /v1/chat/completions ' END,
         upstream_endpoint='/private/upstream', cache_creation_tokens=2,cache_read_tokens=3,
         duration_ms=CASE requested_model WHEN 'stats-main' THEN 120 WHEN 'stats-second' THEN 240 END,
         model='shared-mapped-model' WHERE user_id IN ($1,$2)",
        &[&owner, &other],
    ).await.unwrap();

    let range = "/api/v1/usage/stats?start_date=2026-01-05&end_date=2026-01-05&timezone=America%2FLos_Angeles";
    let full = get(range, &token).await;
    let filtered = get(&format!("{range}&model=stats-main&request_type=stream&stream=false&billing_mode=token&api_key_id={key}&user_id={other}"), &token).await;
    let empty = get(&format!("{range}&model=shared-mapped-model"), &token).await;
    let week = get("/api/v1/usage/stats?period=week&timezone=UTC", &token).await;
    let foreign = get(&format!("{range}&api_key_id={other_key}"), &token).await;
    let bad = get("/api/v1/usage/stats?start_date=2026-02-30", &token).await;
    f.cleanup().await;

    assert_eq!(full.0, StatusCode::OK);
    assert_eq!(
        full.1,
        serde_json::json!({"code":0,"message":"success","data":{
            "total_requests":3,"total_input_tokens":33,"total_output_tokens":21,
            "total_cache_tokens":15,"total_cache_creation_tokens":6,"total_cache_read_tokens":9,
            "total_tokens":69,"total_cost":0.75,"total_actual_cost":0.6,"average_duration_ms":180.0,
            "endpoints":[
                {"endpoint":"/v1/chat/completions","requests":2,"total_tokens":46,"cost":0.5,"actual_cost":0.4},
                {"endpoint":"unknown","requests":1,"total_tokens":23,"cost":0.25,"actual_cost":0.2}
            ]
        }})
    );
    assert_eq!(filtered.0, StatusCode::OK);
    assert_eq!(filtered.1["data"]["total_requests"], 1);
    assert_eq!(filtered.1["data"]["average_duration_ms"], 120.0);
    assert_eq!(empty.0, StatusCode::OK);
    assert_eq!(empty.1["data"]["total_requests"], 0);
    assert_eq!(empty.1["data"]["average_duration_ms"], 0.0);
    assert!(empty.1["data"].get("endpoints").is_none());
    assert_eq!(week.0, StatusCode::OK);
    assert_eq!(week.1["data"]["total_requests"], 1);
    assert_eq!(foreign.0, StatusCode::FORBIDDEN);
    assert_eq!(
        bad,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid start_date format, use YYYY-MM-DD"})
        )
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_dashboard_trend_groups_owned_rows_in_the_server_timezone() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 1).await;
    for name in ["trend-first", "trend-second", "trend-outside"] {
        insert_usage(&f, owner, key, account, name, 0.0).await;
    }
    insert_usage(&f, other, other_key, other_account, "trend-foreign", 0.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET created_at=CASE requested_model
             WHEN 'trend-first' THEN '2026-01-05 15:59:59+00'::timestamptz
             WHEN 'trend-outside' THEN '2026-01-06 08:00:00+00'::timestamptz
             ELSE '2026-01-05 16:00:00+00'::timestamptz END,
         cache_creation_tokens=2,cache_read_tokens=3,model='trend-mapped'
         WHERE user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();

    let range = "/api/v1/usage/dashboard/trend?start_date=2026-01-05&end_date=2026-01-05&timezone=America%2FLos_Angeles";
    let hour = get(&format!("{range}&granularity=hour&user_id={other}"), &token).await;
    let week = get(&format!("{range}&granularity=week"), &token).await;
    let fallback = get(
        &format!("{range}&granularity=unsupported&model=trend-second"),
        &token,
    )
    .await;
    let empty = get(&format!("{range}&model=trend-mapped"), &token).await;
    let foreign = get(&format!("{range}&api_key_id={other_key}"), &token).await;
    f.cleanup().await;

    assert_eq!(hour.0, StatusCode::OK, "{}", hour.1);
    assert_eq!(
        hour.1,
        serde_json::json!({"code":0,"message":"success","data":{
            "start_date":"2026-01-05","end_date":"2026-01-05","granularity":"hour",
            "trend":[
                {"date":"2026-01-05 23:00","requests":1,"input_tokens":11,"output_tokens":7,
                 "cache_creation_tokens":2,"cache_read_tokens":3,"total_tokens":23,"cost":0.25,"actual_cost":0.2},
                {"date":"2026-01-06 00:00","requests":1,"input_tokens":11,"output_tokens":7,
                 "cache_creation_tokens":2,"cache_read_tokens":3,"total_tokens":23,"cost":0.25,"actual_cost":0.2}
            ]
        }})
    );
    assert_eq!(week.0, StatusCode::OK);
    assert_eq!(week.1["data"]["trend"][0]["date"], "2026-02");
    assert_eq!(week.1["data"]["trend"][0]["requests"], 2);
    assert_eq!(fallback.0, StatusCode::OK);
    assert_eq!(fallback.1["data"]["granularity"], "unsupported");
    assert_eq!(fallback.1["data"]["trend"].as_array().unwrap().len(), 1);
    assert_eq!(fallback.1["data"]["trend"][0]["date"], "2026-01-06");
    assert_eq!(empty.0, StatusCode::OK);
    assert_eq!(empty.1["data"]["trend"], serde_json::json!([]));
    assert_eq!(foreign.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_dashboard_models_groups_requested_models_and_hides_account_cost() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (foreign_key, foreign_account) = usage_dependencies(&mut f, other, 1).await;
    for model in ["source-one", "source-two", "source-legacy"] {
        insert_usage(&f, owner, key, account, model, 0.0).await;
    }
    insert_usage(&f, other, foreign_key, foreign_account, "source-one", 0.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET created_at='2026-01-05 12:00:00+00',
          requested_model=CASE requested_model WHEN 'source-legacy' THEN ' ' ELSE ' requested ' END,
          model=CASE model WHEN 'source-legacy' THEN 'legacy' ELSE 'private-routed' END
          WHERE user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();
    let range =
        "/api/v1/usage/dashboard/models?start_date=2026-01-05&end_date=2026-01-05&timezone=UTC";
    let result = get(
        &format!("{range}&model_source=%20requested%20&user_id={other}"),
        &token,
    )
    .await;
    let filtered = get(&format!("{range}&model=legacy&api_key_id={key}"), &token).await;
    let empty = get(&format!("{range}&model=private-routed"), &token).await;
    let invalid = get(&format!("{range}&model_source=upstream"), &token).await;
    let foreign = get(&format!("{range}&api_key_id={foreign_key}"), &token).await;
    f.cleanup().await;

    assert_eq!(result.0, StatusCode::OK, "{}", result.1);
    assert_eq!(
        result.1,
        serde_json::json!({"code":0,"message":"success","data":{
            "start_date":"2026-01-05","end_date":"2026-01-05","models":[
                {"model":"requested","requests":2,"input_tokens":22,"output_tokens":14,
                 "cache_creation_tokens":0,"cache_read_tokens":0,"total_tokens":36,"cost":0.5,"actual_cost":0.4},
                {"model":"legacy","requests":1,"input_tokens":11,"output_tokens":7,
                 "cache_creation_tokens":0,"cache_read_tokens":0,"total_tokens":18,"cost":0.25,"actual_cost":0.2}
            ]
        }})
    );
    assert_eq!(filtered.0, StatusCode::OK);
    assert_eq!(filtered.1["data"]["models"].as_array().unwrap().len(), 1);
    assert_eq!(filtered.1["data"]["models"][0]["model"], "legacy");
    assert_eq!(empty.0, StatusCode::OK);
    assert_eq!(empty.1["data"]["models"], serde_json::json!([]));
    assert_eq!(
        invalid,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid model_source, user usage only supports requested"})
        )
    );
    assert_eq!(foreign.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_dashboard_snapshot_shares_the_range_and_respects_section_flags() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 1).await;
    let group_name = format!("{}-snapshot-group", f.prefix);
    let group: i64 =
        f.db.query_one(
            "INSERT INTO public.groups(name) VALUES($1) RETURNING id",
            &[&group_name],
        )
        .await
        .unwrap()
        .get(0);
    for model in ["snapshot-grouped", "snapshot-none"] {
        insert_usage(&f, owner, key, account, model, 0.0).await;
    }
    insert_usage(&f, other, other_key, other_account, "snapshot-foreign", 0.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET created_at='2026-01-05 04:00:00+00',
          group_id=CASE WHEN requested_model='snapshot-none' THEN NULL ELSE $3::bigint END,
          input_tokens=CASE WHEN requested_model='snapshot-grouped' THEN 20 ELSE 11 END
         WHERE user_id IN ($1,$2)",
        &[&owner, &other, &group],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.groups SET deleted_at=NOW() WHERE id=$1",
        &[&group],
    )
    .await
    .unwrap();

    let args = "start_date=2026-01-05&end_date=2026-01-05&timezone=UTC";
    let url = format!("/api/v1/usage/dashboard/snapshot-v2?{args}");
    let snapshot = get(&format!("{url}&granularity=%20hour%20"), &token).await;
    let trend = get(
        &format!("/api/v1/usage/dashboard/trend?{args}&granularity=hour"),
        &token,
    )
    .await;
    let models = get(&format!("/api/v1/usage/dashboard/models?{args}"), &token).await;
    let groups = get(
        &format!(
            "{url}&include_trend=0&include_model_stats=F&include_group_stats=T&granularity=month"
        ),
        &token,
    )
    .await;
    let metadata = get(
        &format!("{url}&include_trend=false&include_model_stats=false"),
        &token,
    )
    .await;
    let empty = get(
        &format!("{url}&include_group_stats=true&model=missing"),
        &token,
    )
    .await;
    let bad_flag = get(&format!("{url}&include_trend=%20true%20"), &token).await;
    let foreign = get(
        &format!("{url}&include_trend=false&include_model_stats=false&api_key_id={other_key}"),
        &token,
    )
    .await;
    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=$1", &[&group])
        .await
        .unwrap();

    assert_eq!(snapshot.0, StatusCode::OK, "{}", snapshot.1);
    assert_eq!(trend.0, StatusCode::OK);
    assert_eq!(models.0, StatusCode::OK);
    let data = &snapshot.1["data"];
    assert_eq!(data["granularity"], "hour");
    assert_eq!(data["start_date"], "2026-01-05");
    assert_eq!(data["end_date"], "2026-01-05");
    let generated_at = data["generated_at"].as_str().unwrap();
    assert!(chrono::DateTime::parse_from_rfc3339(generated_at).is_ok());
    assert_eq!(generated_at.len(), 20);
    assert!(generated_at.ends_with('Z'));
    assert_eq!(data["trend"], trend.1["data"]["trend"]);
    assert_eq!(data["models"], models.1["data"]["models"]);
    assert!(data.get("groups").is_none());
    assert_eq!(groups.0, StatusCode::OK);
    let groups = &groups.1["data"];
    assert_eq!(groups["granularity"], "day");
    assert!(groups.get("trend").is_none());
    assert!(groups.get("models").is_none());
    assert_eq!(
        groups["groups"],
        serde_json::json!([
            {"group_id":group,"group_name":group_name,"requests":1,"total_tokens":27,"cost":0.25,"actual_cost":0.2},
            {"group_id":0,"group_name":"","requests":1,"total_tokens":18,"cost":0.25,"actual_cost":0.2}
        ])
    );
    assert_eq!(metadata.0, StatusCode::OK);
    assert_eq!(metadata.1["data"].as_object().unwrap().len(), 4);
    assert_eq!(empty.0, StatusCode::OK);
    for section in ["trend", "models", "groups"] {
        assert_eq!(empty.1["data"][section], serde_json::json!([]));
    }
    assert_eq!(
        bad_flag,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid include_trend value, use true or false"})
        )
    );
    assert_eq!(foreign.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_dashboard_batch_key_costs_match_go_windows_and_key_scope() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (idle, _) = usage_dependencies(&mut f, owner, 1).await;
    let (deleted, _) = usage_dependencies(&mut f, owner, 2).await;
    let (foreign, foreign_account) = usage_dependencies(&mut f, other, 3).await;
    for model in ["key-today", "key-30days", "key-old", "key-future"] {
        insert_usage(&f, owner, key, account, model, 0.0).await;
    }
    insert_usage(&f, owner, deleted, account, "key-deleted", 0.0).await;
    insert_usage(&f, other, foreign, foreign_account, "key-foreign", 0.0).await;
    insert_usage(&f, other, key, foreign_account, "key-wrong-owner", 0.0).await;
    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&deleted],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.usage_logs SET created_at=CASE requested_model
          WHEN 'key-today' THEN date_trunc('day',NOW(),'Asia/Shanghai')
          WHEN 'key-30days' THEN NOW()-interval '29 days'
          WHEN 'key-old' THEN NOW()-interval '31 days'
          WHEN 'key-future' THEN NOW()+interval '1 hour'
          ELSE NOW() END,
          actual_cost=CASE requested_model WHEN 'key-today' THEN 1.25 WHEN 'key-30days' THEN 2.50
          WHEN 'key-future' THEN 0.75 ELSE 50 END
          WHERE user_id IN ($1,$2)",
        &[&owner, &other],
    )
    .await
    .unwrap();
    let url = "/api/v1/usage/dashboard/api-keys-usage";
    let response = post_json(
        url,
        &token,
        serde_json::json!({"api_key_ids":[key, foreign, key, idle, deleted, -1, i64::MAX]}),
    )
    .await;
    let empty = post_json(url, &token, serde_json::json!({"api_key_ids":[]})).await;
    let foreign_only = post_json(
        url,
        &token,
        serde_json::json!({"api_key_ids":[foreign, deleted]}),
    )
    .await;
    let invalid = post_json(url, &token, serde_json::json!({"api_key_ids":null})).await;
    let limit = post_json(
        url,
        &token,
        serde_json::json!({"api_key_ids":vec![key; 101]}),
    )
    .await;
    let unauthorized = post_json(url, "invalid", serde_json::json!({"api_key_ids":[key]})).await;
    f.cleanup().await;

    assert_eq!(response.0, StatusCode::OK, "{}", response.1);
    assert_eq!(
        response.1,
        serde_json::json!({"code":0,"message":"success","data":{"stats":{
            (key.to_string()):{"api_key_id":key,"today_actual_cost":2.0,"total_actual_cost":3.75},
            (idle.to_string()):{"api_key_id":idle,"today_actual_cost":0.0,"total_actual_cost":0.0}
        }}})
    );
    for result in [empty, foreign_only] {
        assert_eq!(
            result,
            (
                StatusCode::OK,
                serde_json::json!({"code":0,"message":"success","data":{"stats":{}}})
            )
        );
    }
    assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        limit,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Too many API key IDs (maximum 100 allowed)"})
        )
    );
    assert_eq!(unauthorized.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_dashboard_overview_counts_live_keys_and_scoped_platform_totals() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let (idle, idle_email, idle_version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let idle_token = signed_token(idle, &idle_email, "user", idle_version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (inactive_key, _) = usage_dependencies(&mut f, owner, 1).await;
    let (deleted_key, _) = usage_dependencies(&mut f, owner, 2).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 3).await;
    f.db.execute(
        "UPDATE public.api_keys SET status='inactive' WHERE id=$1",
        &[&inactive_key],
    )
    .await
    .unwrap();
    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&deleted_key],
    )
    .await
    .unwrap();
    let mut groups = Vec::new();
    for platform in ["anthropic", "composite"] {
        let group: i64 =
            f.db.query_one(
                "INSERT INTO public.groups(name,platform) VALUES($1,$2) RETURNING id",
                &[&format!("{}-{platform}", f.prefix), &platform],
            )
            .await
            .unwrap()
            .get(0);
        groups.push(group);
    }
    for model in [
        "group-platform",
        "composite-fallback",
        "zero-price",
        "today-a",
        "today-b",
        "old",
    ] {
        insert_usage(&f, owner, key, account, model, 0.0).await;
    }
    insert_usage(&f, other, other_key, other_account, "overview-foreign", 0.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET
          created_at=CASE WHEN requested_model='old' THEN NOW()-interval '2 days' ELSE NOW()+interval '1 hour' END,
          group_id=CASE requested_model WHEN 'group-platform' THEN $2::bigint WHEN 'composite-fallback' THEN $3::bigint END,
          cache_read_tokens=3,cache_creation_tokens=2,
          duration_ms=CASE requested_model WHEN 'old' THEN 400 WHEN 'group-platform' THEN 200 END,
          actual_cost=CASE requested_model WHEN 'zero-price' THEN 0 WHEN 'group-platform' THEN 2 ELSE 0.25 END
         WHERE user_id=$1", &[&owner,&groups[0],&groups[1]],
    ).await.unwrap();
    let url = "/api/v1/usage/dashboard/stats";
    let overview = get(&format!("{url}?user_id={other}&api_key_id=invalid"), &token).await;
    let empty = get(url, &idle_token).await;
    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();

    assert_eq!(overview.0, StatusCode::OK, "{}", overview.1);
    assert_eq!(
        overview.1,
        serde_json::json!({"code":0,"message":"success","data":{
            "total_api_keys":2,"active_api_keys":1,"total_requests":6,
            "total_input_tokens":66,"total_output_tokens":42,"total_cache_creation_tokens":12,"total_cache_read_tokens":18,
            "total_tokens":138,"total_cost":1.5,"total_actual_cost":3.0,
            "today_requests":5,"today_input_tokens":55,"today_output_tokens":35,"today_cache_creation_tokens":10,
            "today_cache_read_tokens":15,"today_tokens":115,"today_cost":1.25,"today_actual_cost":2.75,
            "average_duration_ms":300.0,"rpm":1,"tpm":18,
            "by_platform":[
              {"platform":"anthropic","total_requests":1,"total_tokens":23,"total_actual_cost":2.0,
               "today_requests":1,"today_tokens":23,"today_actual_cost":2.0},
              {"platform":"openai","total_requests":4,"total_tokens":92,"total_actual_cost":1.0,
               "today_requests":3,"today_tokens":69,"today_actual_cost":0.75}
            ]
        }})
    );
    assert_eq!(empty.0, StatusCode::OK, "{}", empty.1);
    let data = empty.1["data"].as_object().unwrap();
    assert!(!data.contains_key("by_platform"));
    assert_eq!(data.len(), 21);
    assert!(data.values().all(|field| field.as_f64() == Some(0.0)));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_error_detail_obeys_visibility_and_owner_scope() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (foreign_key, _) = usage_dependencies(&mut f, other, 1).await;
    let setting = "allow_user_view_error_requests";
    let before: Option<(String, SystemTime)> =
        f.db.query_opt(
            "SELECT value, updated_at FROM public.settings WHERE key=$1",
            &[&setting],
        )
        .await
        .unwrap()
        .map(|row| (row.get(0), row.get(1)));
    let set = "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,NOW()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at";
    f.db.execute("DELETE FROM public.settings WHERE key=$1", &[&setting])
        .await
        .unwrap();
    let root = "/api/v1/usage/errors";
    let missing_switch = get(&format!("{root}/invalid"), &token).await;
    f.db.execute(set, &[&setting, &"TRUE"]).await.unwrap();
    let uppercase_switch = get(&format!("{root}/invalid"), &token).await;
    f.db.execute(set, &[&setting, &"true"]).await.unwrap();
    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&key],
    )
    .await
    .unwrap();
    let owned: i64 = f.db.query_one(
        "INSERT INTO public.ops_error_logs(user_id,api_key_id,account_id,created_at,model,requested_model,
            inbound_endpoint,upstream_endpoint,platform,error_phase,error_type,status_code,upstream_status_code,
            error_message,error_body,upstream_error_detail,upstream_error_message,client_ip,request_type,stream,user_agent)
         VALUES($1,$2,$3,'2026-01-05 12:34:56.123400+00','internal-model','requested-model',
            '/v1/responses','private-endpoint','openai','request','rate_limit_error',429,503,
            'User-visible error','A sanitized error','private detail','private message',
            '192.0.2.5/24',2,true,'synthetic-client') RETURNING id", &[&owner,&key,&account],
    ).await.unwrap().get(0);
    let mismatched: i64 = f.db.query_one(
        "INSERT INTO public.ops_error_logs(user_id,api_key_id,error_phase,error_type) VALUES($1,$2,'network','error') RETURNING id",
        &[&owner,&foreign_key],
    ).await.unwrap().get(0);
    let wrong_owner: i64 = f.db.query_one(
        "INSERT INTO public.ops_error_logs(user_id,api_key_id,error_phase,error_type) VALUES($1,$2,'auth','error') RETURNING id",
        &[&other,&key],
    ).await.unwrap().get(0);
    let own = get(&format!("{root}/{owned}"), &token).await;
    let mismatched_key = get(&format!("{root}/{mismatched}"), &token).await;
    let foreign = get(&format!("{root}/{wrong_owner}"), &token).await;
    let missing = get(&format!("{root}/{}", i64::MAX), &token).await;
    let malformed = get(&format!("{root}/0"), &token).await;
    let unauthenticated = get(&format!("{root}/{owned}"), "invalid").await;
    f.db.execute(
        "DELETE FROM public.ops_error_logs WHERE id=ANY($1)",
        &[&vec![owned, mismatched, wrong_owner]],
    )
    .await
    .unwrap();
    if let Some((value, updated)) = before {
        f.db.execute(
            "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
            &[&setting, &value, &updated],
        )
        .await
        .unwrap();
    } else {
        f.db.execute("DELETE FROM public.settings WHERE key=$1", &[&setting])
            .await
            .unwrap();
    }
    f.cleanup().await;

    let disabled = (
        StatusCode::FORBIDDEN,
        serde_json::json!({"code":403,"message":"Error requests view is disabled"}),
    );
    assert_eq!(missing_switch, disabled);
    assert_eq!(uppercase_switch, disabled);
    assert_eq!(own.0, StatusCode::OK, "{}", own.1);
    assert_eq!(
        own.1,
        serde_json::json!({"code":0,"message":"success","data":{
            "id":owned,"created_at":"2026-01-05T12:34:56.1234Z","model":"requested-model",
            "inbound_endpoint":"/v1/responses","status_code":503,"category":"rate_limit","platform":"openai",
            "message":"User-visible error","key_name":"usage-key-0","key_deleted":true,
            "client_ip":"192.0.2.5","request_type":2,"stream":true,"user_agent":"synthetic-client",
            "error_body":"A sanitized error","upstream_status_code":503
        }})
    );
    assert_eq!(mismatched_key.0, StatusCode::OK);
    assert_eq!(mismatched_key.1["data"]["key_name"], "");
    assert!(
        mismatched_key.1["data"]
            .get("upstream_status_code")
            .is_none()
    );
    assert_eq!(foreign, missing);
    assert_eq!(
        missing,
        (
            StatusCode::NOT_FOUND,
            serde_json::json!({"code":404,"message":"ops error log not found","reason":"OPS_ERROR_NOT_FOUND"})
        )
    );
    assert_eq!(
        malformed,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid id"})
        )
    );
    assert_eq!(unauthenticated.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_error_list_filters_client_errors_and_pages_visible_fields() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, _) = usage_dependencies(&mut f, owner, 0).await;
    let (foreign_key, _) = usage_dependencies(&mut f, other, 1).await;
    let setting = "allow_user_view_error_requests";
    let before: Option<(String, SystemTime)> =
        f.db.query_opt(
            "SELECT value, updated_at FROM public.settings WHERE key=$1",
            &[&setting],
        )
        .await
        .unwrap()
        .map(|row| (row.get(0), row.get(1)));
    let set = "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,NOW()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=EXCLUDED.updated_at";
    f.db.execute(set, &[&setting, &"false"]).await.unwrap();
    let url = "/api/v1/usage/errors";
    let closed = get(&format!("{url}?api_key_id=bad"), &token).await;
    f.db.execute(set, &[&setting, &"true"]).await.unwrap();
    let ids: Vec<i64> = f.db.query(
        "INSERT INTO public.ops_error_logs(user_id,api_key_id,created_at,requested_model,error_phase,error_type,
            status_code,upstream_status_code,is_count_tokens,is_business_limited,error_body)
         SELECT CASE WHEN mine THEN $1::bigint ELSE $2::bigint END, CASE WHEN mine THEN $3::bigint ELSE $4::bigint END,
                '2026-01-06 07:30:00+00'::timestamptz + age * interval '1 hour',
                model,phase,kind,status,upstream,count_tokens,business,'private-body'
         FROM (VALUES
            (true, 0,'model%rate','request','rate_limit_error',429,529,false,true),
            (true, 0,'model-other','request','cyber_policy',200,NULL,false,false),
            (true, 0,'model-recovered','upstream','provider_error',200,503,false,false),
            (true, 0,'model-count','request','invalid_request_error',400,NULL,true,false),
            (false,0,'model-foreign','auth','error',401,NULL,false,false),
            (true, 1,'model-next-day','auth','error',401,NULL,false,false)
         ) fixture(mine,age,model,phase,kind,status,upstream,count_tokens,business)
         RETURNING id", &[&owner,&other,&key,&foreign_key],
    ).await.unwrap().iter().map(|row| row.get(0)).collect();
    let range =
        format!("{url}?start_date=2026-01-05&end_date=2026-01-05&timezone=America%2FLos_Angeles");
    let first = get(
        &format!("{range}&limit=1&sort_by=status_code&sort_order=asc&user_id={other}"),
        &token,
    )
    .await;
    let second = get(
        &format!("{range}&limit=1&page=2&sort_by=status_code&sort_order=asc"),
        &token,
    )
    .await;
    let filtered = get(
        &format!("{range}&model=MODEL%25&status_code=529&category=rate_limit&api_key_id={key}"),
        &token,
    )
    .await;
    let foreign = get(
        &format!("{range}&api_key_id={foreign_key}&page_size=500"),
        &token,
    )
    .await;
    let invalid = get(&format!("{range}&api_key_id=-1"), &token).await;
    f.db.execute(
        "DELETE FROM public.ops_error_logs WHERE id=ANY($1)",
        &[&ids],
    )
    .await
    .unwrap();
    if let Some((value, updated)) = before {
        f.db.execute(
            "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
            &[&setting, &value, &updated],
        )
        .await
        .unwrap();
    } else {
        f.db.execute("DELETE FROM public.settings WHERE key=$1", &[&setting])
            .await
            .unwrap();
    }
    f.cleanup().await;

    assert_eq!(
        closed,
        (
            StatusCode::FORBIDDEN,
            serde_json::json!({"code":403,"message":"Error requests view is disabled"})
        )
    );
    for result in [&first, &second, &filtered, &foreign] {
        assert_eq!(result.0, StatusCode::OK, "{}", result.1);
    }
    assert_eq!(first.1["data"]["total"], 2);
    assert_eq!(first.1["data"]["pages"], 2);
    assert_eq!(first.1["data"]["items"][0]["category"], "cyber");
    assert_eq!(second.1["data"]["page"], 2);
    assert_eq!(
        second.1["data"]["items"][0],
        serde_json::json!({
            "id":ids[0],"created_at":"2026-01-06T07:30:00Z","model":"model%rate","inbound_endpoint":"",
            "status_code":529,"category":"rate_limit","platform":"","message":"","key_name":"usage-key-0",
            "key_deleted":false,"stream":false
        })
    );
    assert_eq!(filtered.1["data"]["total"], 1);
    assert_eq!(filtered.1["data"]["items"][0], second.1["data"]["items"][0]);
    assert_eq!(
        foreign.1["data"],
        serde_json::json!({"items":[],"total":0,"page":1,"page_size":100,"pages":1})
    );
    assert_eq!(
        invalid,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid api_key_id"})
        )
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn configured_timezone_drives_usage_and_public_settings() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    insert_usage(&f, owner, key, account, "custom-zone", 0.0).await;
    f.db.execute(
        "UPDATE public.usage_logs SET created_at='2026-07-05 23:45:00+00' WHERE user_id=$1",
        &[&owner],
    )
    .await
    .unwrap();
    let config = RuntimeConfig::from_json(&serde_json::to_vec(&serde_json::json!({
        "timezone":"Pacific/Honolulu",
        "panel":{
            "database_url":"host=127.0.0.1 port=55432 user=postgres dbname=sub2api_rust_panel_test",
            "jwt_secret":SECRET
        }
    })).unwrap());
    let Ok(config) = config else {
        f.cleanup().await;
        panic!("RuntimeConfig must accept a configured server timezone");
    };
    let request =
        |path| panel_request_with_config(config.clone(), axum::http::Method::GET, path, &token, "");
    let list =
        request("/api/v1/usage?start_date=2026-07-05&end_date=2026-07-05&timezone=Unknown%2FZone")
            .await;
    let trend = request("/api/v1/usage/dashboard/trend?start_date=2026-07-05&end_date=2026-07-05&timezone=UTC&granularity=hour").await;
    let settings = request("/api/v1/settings/public").await;
    f.cleanup().await;

    assert_eq!(list.0, StatusCode::OK, "{}", list.1);
    assert_eq!(list.1["data"]["total"], 1);
    assert_eq!(trend.0, StatusCode::OK, "{}", trend.1);
    assert_eq!(trend.1["data"]["trend"][0]["date"], "2026-07-05 13:00");
    assert_eq!(settings.0, StatusCode::OK, "{}", settings.1);
    assert_eq!(settings.1["data"]["server_timezone"], "Pacific/Honolulu");
    assert_eq!(settings.1["data"]["server_utc_offset"], "-10:00");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn daily_key_usage_scopes_rows_and_separates_window_from_buckets() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (key, account) = usage_dependencies(&mut f, owner, 0).await;
    let (idle, _) = usage_dependencies(&mut f, owner, 1).await;
    let (foreign, _) = usage_dependencies(&mut f, other, 2).await;
    for model in ["daily-first", "daily-second", "daily-outside"] {
        insert_usage(&f, owner, key, account, model, 0.0).await;
    }
    insert_usage(&f, other, key, account, "daily-foreign", 0.0).await;
    let dates = f.db.query_one(
        "WITH bounds AS (SELECT date_trunc('day',NOW() AT TIME ZONE 'America/Los_Angeles') AS day), updated AS (
           UPDATE public.usage_logs SET cache_creation_tokens=2,cache_read_tokens=3,
               created_at=(day + CASE requested_model WHEN 'daily-first' THEN interval '1 hour'
                   WHEN 'daily-outside' THEN interval '1 day' ELSE interval '21 hours' END) AT TIME ZONE 'America/Los_Angeles'
           FROM bounds WHERE api_key_id=$1 RETURNING 1)
         SELECT day::date::text, (day::date+1)::text FROM bounds", &[&key],
    ).await.unwrap();
    let first: &str = dates.get(0);
    let second: &str = dates.get(1);
    let url = "/api/v1/user/api-keys";
    let own = get(
        &format!("{url}/{key}/usage/daily?days=1&timezone=America%2FLos_Angeles"),
        &token,
    )
    .await;
    let empty = get(
        &format!("{url}/{idle}/usage/daily?timezone=America%2FLos_Angeles"),
        &token,
    )
    .await;
    let foreign = get(&format!("{url}/{foreign}/usage/daily?days=1"), &token).await;
    let malformed = get(&format!("{url}/bad/usage/daily?days=0"), &token).await;
    let invalid_days = get(&format!("{url}/{key}/usage/daily?days=%201"), &token).await;
    f.db.execute(
        "UPDATE public.api_keys SET deleted_at=NOW() WHERE id=$1",
        &[&key],
    )
    .await
    .unwrap();
    let deleted = get(&format!("{url}/{key}/usage/daily?days=1"), &token).await;
    f.cleanup().await;

    assert_eq!(own.0, StatusCode::OK, "{}", own.1);
    let point = |date: &str| {
        serde_json::json!({"date":date,"requests":1,"input_tokens":11,"output_tokens":7,
        "cache_read_tokens":3,"cache_write_tokens":2,"total_tokens":23,"cost":0.25,"actual_cost":0.2})
    };
    assert_eq!(
        own.1["data"],
        serde_json::json!({"days":1,"start_date":first,"end_date":first,
        "items":[point(first),point(second)]})
    );
    assert_eq!(empty.0, StatusCode::OK);
    assert_eq!(empty.1["data"]["days"], 30);
    assert_eq!(empty.1["data"]["items"], serde_json::json!([]));
    assert_eq!(
        foreign,
        (
            StatusCode::FORBIDDEN,
            serde_json::json!({"code":403,"message":"Not authorized to access this API key's usage"})
        )
    );
    assert_eq!(deleted.0, StatusCode::NOT_FOUND);
    assert_eq!(deleted.1["reason"], "API_KEY_NOT_FOUND");
    assert_eq!(
        malformed,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid API key ID"})
        )
    );
    assert_eq!(
        invalid_days,
        (
            StatusCode::BAD_REQUEST,
            serde_json::json!({"code":400,"message":"Invalid days, allowed range is 1-90"})
        )
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn usage_request_and_billing_filters_include_legacy_rows() {
    let mut f = Fixture::new().await;
    let (owner, email, version) = f.user("user").await;
    let (other, _, _) = f.user("user").await;
    let token = signed_token(owner, &email, "user", version);
    let (owner_key, owner_account) = usage_dependencies(&mut f, owner, 0).await;
    let (other_key, other_account) = usage_dependencies(&mut f, other, 1).await;
    let insert = r#"
        INSERT INTO public.usage_logs(user_id, api_key_id, account_id, model, request_type,
            stream, openai_ws_mode, native_compaction_v2, billing_type, billing_mode, image_count, image_size)
        SELECT $1,$2,$3,model,request_type,stream,ws,compact,billing_type,mode,image_count,
            CASE WHEN image_count > 0 AND mode IS DISTINCT FROM 'video' THEN '1K' END
        FROM (VALUES
            ('legacy-sync',0,false,false,false,0,NULL,NULL),
            ('legacy-stream',0,true,false,true,1,'',0),
            ('legacy-ws',0,true,true,false,0,NULL,2),
            ('explicit-sync',1,true,false,false,1,'per_request',3),
            ('explicit-stream',2,false,true,true,1,'token',4),
            ('explicit-ws',3,false,false,false,0,'image',0),
            ('blocked',4,true,false,false,0,'video',2),
            ('live',5,true,false,false,-1,'video',0)
        ) AS fixture(model, request_type,stream,ws,compact,billing_type,mode,image_count)"#;
    f.db.execute(insert, &[&owner, &owner_key, &owner_account])
        .await
        .unwrap();
    f.db.execute(insert, &[&other, &other_key, &other_account])
        .await
        .unwrap();

    let matches: &[(&str, &[&str])] = &[
        (
            "request_type=%20SyNc%20&stream=bad",
            &["explicit-sync", "legacy-sync"],
        ),
        ("request_type=stream", &["explicit-stream", "legacy-stream"]),
        ("request_type=ws_v2", &["explicit-ws", "legacy-ws"]),
        (
            "request_type=unknown",
            &["legacy-stream", "legacy-sync", "legacy-ws"],
        ),
        ("request_type=cyber", &["blocked"]),
        ("request_type=live", &["live"]),
        (
            "stream=True",
            &[
                "blocked",
                "explicit-sync",
                "legacy-stream",
                "legacy-ws",
                "live",
            ],
        ),
        (
            "stream=0&request_type=%20",
            &["explicit-stream", "explicit-ws", "legacy-sync"],
        ),
        (
            "native_compaction_v2=T&billing_type=%2B1&billing_mode=token",
            &["explicit-stream", "legacy-stream"],
        ),
        (
            "native_compaction_v2=False&billing_mode=image",
            &["explicit-ws", "legacy-ws"],
        ),
        ("billing_mode=per_request", &["explicit-sync"]),
        ("billing_mode=%20video%20", &["blocked", "live"]),
        ("billing_type=-1", &["live"]),
        ("billing_mode=token&model=legacy-sync", &["legacy-sync"]),
    ];
    let errors = [
        (
            "request_type=websocket",
            "invalid request_type, allowed values: unknown, sync, stream, ws_v2, cyber, live",
        ),
        ("stream=yes", "Invalid stream value, use true or false"),
        (
            "native_compaction_v2=TrUe",
            "Invalid native_compaction_v2 value, use true or false",
        ),
        ("billing_type=128", "Invalid billing_type"),
        ("billing_mode=TOKEN", "Invalid billing_mode"),
    ];
    let mut responses = Vec::new();
    for &(query, models) in matches {
        responses.push((
            query,
            models,
            get(&format!("/api/v1/usage?{query}"), &token).await,
        ));
    }
    let mut invalid_responses = Vec::new();
    for (query, message) in errors {
        invalid_responses.push((
            query,
            message,
            get(&format!("/api/v1/usage?{query}"), &token).await,
        ));
    }
    f.cleanup().await;

    for (query, expected, (status, body)) in responses {
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        assert_eq!(body["data"]["total"], expected.len(), "{query}");
        let mut models = Vec::new();
        for row in body["data"]["items"].as_array().unwrap() {
            assert_eq!(row["user_id"], owner, "{query}");
            models.push(row["model"].as_str().unwrap());
        }
        models.sort_unstable();
        assert_eq!(models, expected, "{query}");
    }
    for (query, message, (status, body)) in invalid_responses {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(
            body,
            serde_json::json!({"code":400,"message":message}),
            "{query}"
        );
    }
}

#[path = "panel_postgres/self_announcements.rs"]
mod self_announcements;

#[path = "panel_postgres/self_monitors.rs"]
mod self_monitors;

#[path = "panel_postgres/self_subscriptions.rs"]
mod self_subscriptions;

#[path = "panel_postgres/self_notice.rs"]
mod self_notice;

#[path = "panel_postgres/self_passkeys.rs"]
mod self_passkeys;

#[path = "panel_postgres/self_redeem.rs"]
mod self_redeem;

#[path = "panel_postgres/self_affiliate.rs"]
mod self_affiliate;

#[path = "panel_postgres/self_channels.rs"]
mod self_channels;

#[path = "panel_postgres/self_recovery.rs"]
mod self_recovery;

#[path = "panel_postgres/self_mcp.rs"]
mod self_mcp;

#[path = "panel_postgres/self_legacy.rs"]
mod self_legacy;

#[path = "panel_postgres/self_external.rs"]
mod self_external;

#[path = "panel_postgres/self_ceremony.rs"]
mod self_ceremony;

#[path = "panel_postgres/self_key_groups.rs"]
mod self_key_groups;
