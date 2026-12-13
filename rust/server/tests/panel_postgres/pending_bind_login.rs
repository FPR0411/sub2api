//! Password binding uses browser validation, not the registration or exchange gates.
use super::*;
const PATH: &str = "/api/v1/auth/oauth/pending/bind-login";
const MISSING: &str = "PENDING_AUTH_SESSION_NOT_FOUND";
const MISMATCH: &str = "PENDING_AUTH_BROWSER_MISMATCH";
const EXPIRED: &str = "PENDING_AUTH_SESSION_EXPIRED";
const CONSUMED: &str = "PENDING_AUTH_SESSION_CONSUMED";
const FORM: &str = r#"{"email":"person@example.invalid","password":"x","adopt_display_name":true,"adopt_avatar":false}"#;

async fn bind(b: &Binding, raw: &str, body: &str) -> Reply {
    submit(&b.app, PATH, raw, body).await
}
fn rejected(r: &Reply, status: u16, reason: &str) {
    assert!(
        r.headers
            .get("cache-control")
            .is_some_and(|v| v == "no-store"),
        "pending errors must not be cacheable"
    );
    assert!(data(r)["reason"] == reason, "missing pending error");
    denied(r, status, reason);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn invalid_fields_precede_cookies_and_share_only_the_bind_rate_budget() {
    let mock = Mock::new().await;
    let (b, jar, _, raw) = create(&mock).await;
    let mut bad = Vec::new();
    for text in [
        "{",
        "null",
        r#"{"email":"person@example.invalid"}"#,
        r#"{"password":"fixture-only","email":"invalid"}"#,
        r#"{"email":"person@example.invalid","password":""}"#,
        r#"{"email":"person@example.invalid","password":true}"#,
        r#"{"email":"person@example.invalid","password":"fixture-only","adopt_avatar":"false"}"#,
        r#"{"email":"person@example.invalid","password":"fixture-only","adopt_display_name":1}"#,
        &format!("{FORM} []"),
    ] {
        bad.push(bind(&b, "", text).await);
    }
    let large = bind(&b, &raw, &" ".repeat(16385)).await;
    let limited = bind(&b, &raw, "{").await;
    let independent = submit(
        &b.app,
        "/api/v1/auth/oauth/pending/create-account",
        "",
        FORM,
    )
    .await;
    clean(b, &jar).await;
    for r in bad {
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.headers["cache-control"], "no-store");
        assert!(!r.headers.contains_key(SET_COOKIE));
        assert!(
            data(&r)["code"] == 400 && !String::from_utf8_lossy(&r.body).contains("fixture-only")
        );
    }
    preserved(&large, 413, "REQUEST_TOO_LARGE");
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers["retry-after"], "60");
    assert_eq!(limited.headers["cache-control"], "no-store");
    assert!(!limited.headers.contains_key(SET_COOKIE));
    assert_eq!(independent.status, StatusCode::BAD_REQUEST);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn both_browser_cookies_are_required_even_with_body_tokens() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let before = version(&b, &token).await;
    let body = json!({"email":b.email,"password":"x","pending_auth_token":token,
        "pending_oauth_token":token,"browser_session_key":jar[BROWSER]})
    .to_string();
    let session = format!("{SESSION}={}", B64.encode(&token));
    let missing = bind(&b, "", &body).await;
    let absent = bind(&b, &session, &body).await;
    let wrong = bind(
        &b,
        &format!("{session}; {BROWSER}={}", B64.encode("other")),
        &body,
    )
    .await;
    let unknown = bind(
        &b,
        &format!(
            "{SESSION}={}; {BROWSER}={}",
            B64.encode("unknown"),
            B64.encode(&jar[BROWSER])
        ),
        &body,
    )
    .await;
    let current = bind(&b, &raw, &body).await;
    let same = before == version(&b, &token).await;
    clean(b, &jar).await;
    rejected(&missing, 404, MISSING);
    rejected(&absent, 401, MISMATCH);
    rejected(&wrong, 401, MISMATCH);
    rejected(&unknown, 404, MISSING);
    preserved(&current, 501, UNSUPPORTED);
    assert!(same);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn consumption_and_both_deadlines_precede_browser_mismatch() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let wrong = format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(&token),
        B64.encode("wrong")
    );
    let db = &b.f.db;
    db.execute("UPDATE public.pending_auth_sessions SET completion_code_expires_at=now()-interval '1 second'
         WHERE session_token=$1",&[&token]).await.unwrap();
    let deadline = bind(&b, &raw, FORM).await;
    db.execute("UPDATE public.pending_auth_sessions SET completion_code_expires_at=NULL,expires_at=now()-interval '1 second'
         WHERE session_token=$1",&[&token]).await.unwrap();
    let expired = bind(&b, &wrong, FORM).await;
    db.execute(
        "UPDATE public.pending_auth_sessions SET consumed_at=now() WHERE session_token=$1",
        &[&token],
    )
    .await
    .unwrap();
    let used = bind(&b, &wrong, FORM).await;
    clean(b, &jar).await;
    rejected(&deadline, 401, EXPIRED);
    rejected(&expired, 401, EXPIRED);
    rejected(&used, 401, CONSUMED);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn targeted_choice_is_not_registration_and_never_signs_in_from_a_hint() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let picked = send(&b.app, &raw, &input(&b.email)).await;
    let before = version(&b, &token).await;
    b.set("backend_mode_enabled", "true").await;
    b.set("turnstile_enabled", "true").await;
    let body = format!(
        r#"{{"EMAIL":"{}","email":null,"Password":" ","password":null,
        "adopt_avatar":null,"adopt_display_name":false,"invitation_code":false,
        "verify_code":42,"turnstile_token":[],"target_user_id":1}}"#,
        b.email
    );
    let same = bind(&b, &raw, &body).await;
    let other = bind(&b, &raw, FORM).await;
    let intact = before == version(&b, &token).await && saved(&b, &token, b.id, &b.email).await;
    let address = b.email.clone();
    clean(b, &jar).await;
    raw_status(&picked, &address);
    preserved(&same, 501, UNSUPPORTED);
    preserved(&other, 501, UNSUPPORTED);
    assert!(intact);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn no_exchange_payload_is_required_and_logout_cannot_be_replayed() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    b.f.db.execute("UPDATE public.pending_auth_sessions SET local_flow_state='{}'::jsonb WHERE session_token=$1",&[&token]).await.unwrap();
    let before = version(&b, &token).await;
    let valid = bind(&b, &raw, FORM).await;
    let same = before == version(&b, &token).await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let consumed = store.consume_pending_logout(&token, &jar[BROWSER]).await;
    let replay = bind(&b, &raw, FORM).await;
    clean(b, &jar).await;
    preserved(&valid, 501, UNSUPPORTED);
    assert!(same && consumed.unwrap());
    rejected(&replay, 401, CONSUMED);
}

#[tokio::test]
async fn no_panel_fails_closed_without_reading_browser_or_echoing_input() {
    let app = crate::application(crate::RuntimeConfig::default()).unwrap();
    let response = submit(&app, PATH, "", FORM).await;
    preserved(&response, 503, "SERVICE_UNAVAILABLE");
    assert!(!String::from_utf8_lossy(&response.body).contains("person@example.invalid"));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn forwarded_addresses_do_not_split_the_direct_peer_bucket() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    let mock = Mock::new().await;
    let (b, jar, _) = start_choice(&mock).await;
    let request = async |peer: u8, sequence: u16| {
        let addr = SocketAddr::from(([127, 0, 0, peer], 40000 + sequence));
        let req = Request::post(PATH)
            .extension(ConnectInfo(addr))
            .header("x-forwarded-for", format!("192.0.2.{sequence}"))
            .body(Body::from("{"))
            .unwrap();
        b.app.clone().oneshot(req).await.unwrap().status()
    };
    let mut results = Vec::new();
    for i in 1..=11 {
        results.push(request(1, i).await);
    }
    let fresh = request(2, 11).await;
    clean(b, &jar).await;
    assert!(results[..10].iter().all(|r| *r == StatusCode::BAD_REQUEST));
    assert_eq!(results[10], StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(fresh, StatusCode::BAD_REQUEST);
}

#[path = "pending_bind_credentials.rs"]
mod credentials;
