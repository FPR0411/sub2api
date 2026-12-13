//! Verify browser-facing login initiation without following the provider URL.
use super::*;
use axum::extract::ConnectInfo;
use serde_json::json;
use std::net::SocketAddr;

const LOGIN: &str = "/api/v1/auth/oauth/linuxdo/start";
const PROOF: &str = r#"{"turnstile_token":"fixture-param","tencent_captcha_ticket":"fixture-ticket","tencent_captcha_randstr":"fixture-randstr"}"#;

async fn send(b: &Binding, method: &str, query: &str, body: &str, handoff: bool, ip: u8) -> Reply {
    let addr = SocketAddr::from(([127, 0, 0, ip], 4123));
    let mut req = Request::builder()
        .method(method)
        .uri(format!("{LOGIN}{query}"))
        .extension(ConnectInfo(addr))
        .header("content-type", "application/json")
        .header("x-forwarded-for", format!("192.0.2.{}", body.len() % 255))
        .header("x-forwarded-proto", "https");
    if handoff {
        req = req.header("cookie", format!("{HANDOFF}={}", b.token));
    }
    let reply = b
        .app
        .clone()
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let (parts, body) = reply.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}
fn authorize(r: &Reply, post: bool) -> String {
    assert_eq!(
        r.status,
        if post {
            StatusCode::OK
        } else {
            StatusCode::FOUND
        }
    );
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["referrer-policy"], "no-referrer");
    let url = if post {
        assert!(!r.headers.contains_key(LOCATION));
        let reply: Value = serde_json::from_slice(&r.body).unwrap();
        let url = reply["data"]["authorize_url"].as_str().unwrap();
        assert!(reply == json!({"code":0,"message":"success","data":{"authorize_url":url}}));
        url.to_owned()
    } else {
        r.headers[LOCATION].to_str().unwrap().to_owned()
    };
    assert!(
        !url.contains(FIXTURE_SECRET)
            && !url.contains("fixture-ticket")
            && !url.contains("fixture-param")
    );
    url
}
fn check(r: &Reply, post: bool, pkce: bool, path: &str, promo: &str) -> BTreeMap<String, String> {
    let url = authorize(r, post);
    let map = cookies(r, true);
    assert_eq!(map.len(), if pkce { 8 } else { 7 });
    assert!(map["linuxdo_oauth_intent"] == "login" && map["linuxdo_oauth_redirect"] == path);
    assert!(map["oauth_promo_code"] == promo && map["oauth_pending_session"].is_empty());
    assert!(map["linuxdo_oauth_bind_user"].is_empty() && !map.contains_key(HANDOFF));
    let state = &map["linuxdo_oauth_state"];
    let browser = &map["oauth_pending_browser_session"];
    assert!(
        browser != state
            && B64.decode(state).unwrap().len() == 32
            && B64.decode(browser).unwrap().len() == 32
    );
    let parsed = reqwest::Url::parse(&url).unwrap();
    let q: BTreeMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(parsed.query_pairs().count(), q.len());
    assert!(
        q["client_id"] == "client*~ 1"
            && q["redirect_uri"] == CALLBACK
            && q["response_type"] == "code"
            && q["state"] == *state
    );
    if pkce {
        let v = &map["linuxdo_oauth_verifier"];
        assert_eq!(B64.decode(v).unwrap().len(), 32);
        assert!(!url.contains(v) && !url.contains(browser));
        assert!(
            q["code_challenge_method"] == "S256"
                && q["code_challenge"] == B64.encode(Sha256::digest(v.as_bytes()))
        );
        assert!(
            url.starts_with("http://127.0.0.1:4321/authorize?")
                && q["tenant"] == "public"
                && q["scope"] == "user profile"
        );
        assert_eq!(q.len(), 8);
    } else {
        assert!(
            url.starts_with("https://connect.linux.do/oauth2/authorize?") && q["scope"] == "user"
        );
        assert_eq!(q.len(), 5);
    }
    map
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn get_redirect_and_post_vue_json_start_login_without_a_user_or_writes() {
    let b = configured().await;
    let snapshot = async || -> (String, i64, i64) {
        let row=b.f.db.query_one("SELECT xmin::text,(SELECT count(*) FROM public.pending_auth_sessions),
            (SELECT count(*) FROM public.auth_identities WHERE user_id=$1) FROM public.users WHERE id=$1",&[&b.id]).await.unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    let before = snapshot().await;
    let get=send(&b,"GET","?intent=unknown&intent=bind&redirect=%2Fprofile%3Fa%3D1%23top&redirect=/other&promo_code=+save+&promo_code=ignored","",false,1).await;
    let post = send(
        &b,
        "POST",
        "?redirect=//other.invalid&user_id=1&client_id=ignored",
        PROOF,
        true,
        1,
    )
    .await;
    let after = snapshot().await;
    b.finish().await;
    let a = check(&get, false, false, "/profile?a=1#top", "save");
    let z = check(&post, true, false, "/dashboard", "");
    for key in ["linuxdo_oauth_state", "oauth_pending_browser_session"] {
        assert!(a[key] != z[key]);
    }
    assert_eq!(before, after);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn post_ignores_unverified_body_when_action_captcha_off_and_issues_fresh_pkce() {
    let mut cfg=crate::RuntimeConfig::from_json(br#"{"linuxdo_connect":{"authorize_url":"http://127.0.0.1:4321/authorize?tenant=public&state=old","scopes":"user profile","use_pkce":true}}"#).unwrap();
    cfg.panel = crate::panel_config().panel;
    let mut b = configured().await;
    b.app = crate::application(cfg).unwrap();
    let mut results = Vec::new();
    for body in [
        "",
        "{",
        r#"{"intent":"bind","redirect":"/from-body","promo_code":"ignored"}"#,
        &"x".repeat(16384),
    ] {
        results.push(
            send(
                &b,
                "POST",
                "?redirect=/dashboard&promo_code=x",
                body,
                false,
                1,
            )
            .await,
        );
    }
    b.finish().await;
    let mut verifiers = std::collections::BTreeSet::new();
    for r in results {
        let m = check(&r, true, true, "/dashboard", "x");
        assert!(verifiers.insert(m["linuxdo_oauth_verifier"].clone()));
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn backend_mode_then_action_captcha_then_provider_settings_precede_cookies() {
    let b = Binding::new().await;
    b.set("backend_mode_enabled", "true").await;
    b.set("tencent_captcha_enabled", "true").await;
    let mode = send(&b, "POST", "", PROOF, false, 1).await;
    b.set("backend_mode_enabled", "false").await;
    let conflict = send(&b, "GET", "", "", false, 1).await;
    b.set("turnstile_enabled", "false").await;
    let tencent = send(&b, "POST", "?intent=bind", PROOF, true, 1).await;
    b.set("aliyun_captcha_enabled", "true").await;
    let both = send(&b, "POST", "", PROOF, false, 1).await;
    b.set("tencent_captcha_enabled", "false").await;
    let aliyun = send(&b, "GET", "", "", false, 1).await;
    b.set("aliyun_captcha_enabled", "false").await;
    let disabled = send(&b, "GET", "", "", false, 1).await;
    b.set(ENABLED, "true").await;
    let invalid = send(&b, "POST", "", "", false, 1).await;
    b.finish().await;
    for r in [
        &mode, &conflict, &both, &tencent, &aliyun, &disabled, &invalid,
    ] {
        assert!(!r.headers.contains_key(SET_COOKIE));
    }
    rejected(
        &mode,
        403,
        None,
        "Backend mode is active. Registration and self-service auth flows are disabled.",
    );
    for r in [conflict, both] {
        rejected(
            &r,
            503,
            Some("CAPTCHA_PROVIDER_CONFLICT"),
            "multiple captcha providers are enabled",
        );
    }
    for r in [tencent, aliyun] {
        rejected(
            &r,
            501,
            Some("CAPTCHA_UNSUPPORTED"),
            "captcha verification is unsupported in this build",
        );
    }
    rejected(
        &disabled,
        404,
        Some("OAUTH_DISABLED"),
        "oauth login is disabled",
    );
    rejected(
        &invalid,
        500,
        Some("OAUTH_CONFIG_INVALID"),
        "oauth client id not configured",
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn bind_aliases_require_handoff_while_dedicated_bind_remains_separate() {
    let b = configured().await;
    let id = b.id;
    let no = send(&b, "GET", "?intent=BIND", "", false, 1).await;
    let yes = send(
        &b,
        "GET",
        "?intent=+BiND+&intent=login&redirect=/profile",
        "",
        true,
        1,
    )
    .await;
    let post = send(&b, "POST", "?intent=bind_current_user", PROOF, true, 1).await;
    b.set("turnstile_enabled", "false").await;
    b.set("aliyun_captcha_enabled", "true").await;
    let blocked = send(&b, "GET", "?intent=bind", "", true, 1).await;
    let forced = request(&b, "?intent=login", Some(&b.token), true).await;
    b.finish().await;
    rejected(&no, 401, Some("UNAUTHORIZED"), "authentication required");
    let clears = cookies(&no, true);
    assert!(clears.len() == 1 && clears[HANDOFF].is_empty());
    redirect(&yes, id, true, false, "/profile", "");
    let url = authorize(&post, true);
    let pair = cookies(&post, true);
    assert_eq!(pair.len(), 8);
    assert!(pair[HANDOFF].is_empty() && pair["linuxdo_oauth_intent"] == "bind_current_user");
    let get_pair = cookies(&yes, true);
    assert!(pair["linuxdo_oauth_bind_user"] == get_pair["linuxdo_oauth_bind_user"]);
    assert!(url.ends_with(&format!("&state={}", pair["linuxdo_oauth_state"])));
    rejected(
        &blocked,
        501,
        Some("CAPTCHA_UNSUPPORTED"),
        "captcha verification is unsupported in this build",
    );
    redirect(&forced, id, true, false, "/dashboard", "");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn post_limit_counts_failed_starts_by_direct_peer_but_get_is_independent() {
    let b = configured().await;
    b.set(ENABLED, "false").await;
    let mut failed = Vec::new();
    for n in 0..20 {
        failed.push(send(&b, "POST", "", &" ".repeat(n), false, 1).await);
    }
    b.set(ENABLED, "true").await;
    let limited = send(&b, "POST", "", PROOF, false, 1).await;
    let other = send(&b, "POST", "", PROOF, false, 2).await;
    let get = send(&b, "GET", "", "", false, 1).await;
    b.finish().await;
    for r in failed {
        rejected(&r, 404, Some("OAUTH_DISABLED"), "oauth login is disabled");
    }
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers["retry-after"], "60");
    assert!(!limited.headers.contains_key(SET_COOKIE));
    let value: Value = serde_json::from_slice(&limited.body).unwrap();
    assert!(
        value
            == json!({"error":"rate limit exceeded","message":"Too many requests, please try again later"})
    );
    check(&other, true, false, "/dashboard", "");
    check(&get, false, false, "/dashboard", "");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn probes_and_oversized_input_cannot_rotate_browser_state() {
    let b = configured().await;
    let head = send(&b, "HEAD", "", "", false, 1).await;
    let oversized = send(&b, "POST", "", &"X".repeat(16385), false, 1).await;
    let query = send(
        &b,
        "GET",
        &format!("?x={}", "y".repeat(16384)),
        "",
        false,
        1,
    )
    .await;
    let promo = send(
        &b,
        "POST",
        &format!("?promo_code={}", "p".repeat(2049)),
        "",
        false,
        1,
    )
    .await;
    b.finish().await;
    for r in [&head, &oversized, &query, &promo] {
        assert!(!r.headers.contains_key(SET_COOKIE) && !r.headers.contains_key(LOCATION));
    }
    assert_eq!(head.status, StatusCode::METHOD_NOT_ALLOWED);
    rejected(
        &oversized,
        413,
        Some("REQUEST_TOO_LARGE"),
        "request body exceeds limit",
    );
    for r in [query, promo] {
        rejected(&r, 413, Some("REQUEST_TOO_LARGE"), "request too large");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn backend_mode_does_not_spend_post_budget_or_read_proof() {
    let b = configured().await;
    b.set("backend_mode_enabled", "true").await;
    let oversized = send(&b, "POST", "", &"x".repeat(16385), false, 1).await;
    let mut blocked = Vec::new();
    for _ in 0..20 {
        blocked.push(send(&b, "POST", "", PROOF, false, 1).await);
    }
    b.set("backend_mode_enabled", "false").await;
    let ok = send(&b, "POST", "", "{}", false, 1).await;
    b.finish().await;
    for reply in std::iter::once(oversized).chain(blocked) {
        rejected(
            &reply,
            403,
            None,
            "Backend mode is active. Registration and self-service auth flows are disabled.",
        );
        assert!(!reply.headers.contains_key(SET_COOKIE));
    }
    check(&ok, true, false, "/dashboard", "");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn login_callback_cannot_reuse_a_previous_binding_target_or_create_a_user() {
    let mut b = configured().await;
    let mut config = crate::panel_config();
    config.linuxdo_connect.use_pkce = true;
    b.app = crate::application(config).unwrap();
    let snapshot = async || -> (i64, i64, i64) {
        let row=b.f.db.query_one(
        "SELECT (SELECT count(*) FROM public.users),(SELECT count(*) FROM public.auth_identities),
            (SELECT count(*) FROM public.pending_auth_sessions)",&[],
    ).await.unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    let before = snapshot().await;
    let old = request(&b, "", Some(&b.token), true).await;
    let mut jar = cookies(&old, true);
    let fresh = send(&b, "POST", "?intent=LOGIN", PROOF, true, 1).await;
    jar.extend(cookies(&fresh, true));
    jar.retain(|_, v| !v.is_empty());
    let state = jar.get("linuxdo_oauth_state").cloned().unwrap_or_default();
    let result =
        callback::callback(&b, &format!("state={state}&code=mock-login"), &jar, true).await;
    let after = snapshot().await;
    b.finish().await;
    authorize(&fresh, true);
    assert!(!jar.contains_key("linuxdo_oauth_bind_user"));
    rejected(
        &result,
        501,
        Some("LINUXDO_LOGIN_UNSUPPORTED"),
        "LinuxDo login is not yet supported",
    );
    callback::cleanup(&result, true);
    assert_eq!(before, after);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn oversized_action_setting_fails_closed_without_disabling_dedicated_binding() {
    let b = configured().await;
    b.set("aliyun_captcha_enabled", &"a".repeat(16385)).await;
    let login = send(&b, "GET", "", "", false, 1).await;
    let forced = request(&b, "", Some(&b.token), true).await;
    let id = b.id;
    b.finish().await;
    rejected(
        &login,
        503,
        Some("SERVICE_UNAVAILABLE"),
        "service temporarily unavailable",
    );
    assert!(!login.headers.contains_key(SET_COOKIE));
    redirect(&forced, id, true, false, "/dashboard", "");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn stalled_captcha_body_times_out_without_issuing_browser_state() {
    let b = configured().await;
    let body = Body::from_stream(futures_util::stream::pending::<
        Result<axum::body::Bytes, std::io::Error>,
    >());
    let req = Request::post(LOGIN).body(body).unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        b.app.clone().oneshot(req),
    )
    .await;
    b.finish().await;
    let reply = result.expect("body deadline").unwrap();
    assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
    assert!(!reply.headers().contains_key(SET_COOKIE) && !reply.headers().contains_key(LOCATION));
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        value,
        json!({"code":400,"message":"Invalid request: body timed out"})
    );
}
