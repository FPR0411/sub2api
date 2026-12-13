//! Validate pending exchange against rows containing private provider payloads.
use super::{
    oauth_logout::{BROWSER, Pending, SESSION, encoded, pair},
    *,
};
const API: &str = "/api/v1/auth/oauth/pending/exchange";
type Problem = (u16, &'static str, &'static str);
const MISSING: Problem = (
    404,
    "PENDING_AUTH_SESSION_NOT_FOUND",
    "pending auth session not found",
);
const MISMATCH: Problem = (
    401,
    "PENDING_AUTH_BROWSER_MISMATCH",
    "pending auth completion code does not match this browser session",
);
const CONSUMED: Problem = (
    401,
    "PENDING_AUTH_SESSION_CONSUMED",
    "pending auth session has already been used",
);
const EXPIRED: Problem = (
    401,
    "PENDING_AUTH_SESSION_EXPIRED",
    "pending auth session has expired",
);
const INVALID: Problem = (
    500,
    "PENDING_AUTH_COMPLETION_INVALID",
    "pending auth completion payload is invalid",
);
const UNSUPPORTED: Problem = (
    501,
    "PENDING_AUTH_COMPLETION_UNSUPPORTED",
    "pending OAuth completion is not yet supported",
);
async fn exchange(b: &Binding, cookies: &[&str], body: &str) -> Reply {
    call(b, API, "", &[], cookies, body.to_owned()).await
}
fn problem(reply: &Reply, (code, reason, message): Problem, clear: bool, tls: bool) {
    assert_eq!(reply.status.as_u16(), code);
    let body: Value = serde_json::from_slice(&reply.body).expect("numeric error envelope");
    assert!(
        body == json!({"code":code,"message":message,"reason":reason}),
        "wrong error fields or leaked data"
    );
    assert_eq!(reply.headers["cache-control"], "no-store");
    let cookies = reply.headers.get_all(SET_COOKIE);
    assert_eq!(cookies.iter().count(), if clear { 2 } else { 0 });
    if clear {
        for (h, name) in cookies.iter().zip([SESSION, BROWSER]) {
            let flag = if tls { "; Secure" } else { "" };
            assert!(
                h.is_sensitive()
                    && *h
                        == format!(
                            "{name}=; Path=/api/v1/auth/oauth; Max-Age=0; HttpOnly{flag}; SameSite=Lax"
                        )
            );
        }
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn optional_decision_and_body_limits_are_checked_before_cookie_cleanup() {
    let b = Binding::new().await;
    let mut accepted = Vec::new();
    let mut denied = Vec::new();
    for input in [
        "",
        " \r\n",
        "null",
        r#"{"adopt_display_name":true,"adopt_display_name":false}"#,
        "{}",
        r#"{"adopt_avatar":false,"adopt_display_name":true}"#,
        r#"{"adopt_display_name":null,"unknown":1}"#,
    ] {
        accepted.push(exchange(&b, &[], input).await);
    }
    for input in [
        "[true,false]",
        "{",
        r#"{"adopt_avatar":"private-input"}"#,
        r#"{"adopt_display_name":0}"#,
        r#"{"ADOPT_AVATAR":{}}"#,
        r#"{"adopt_avatar":"private-input","adopt_avatar":true}"#,
        "{}{}",
    ] {
        denied.push(exchange(&b, &[], input).await);
    }
    let too_big = exchange(&b, &[], &" ".repeat(16385)).await;
    let max = exchange(&b, &[], &" ".repeat(16384)).await;
    b.finish().await;
    for r in denied {
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(!r.headers.contains_key(SET_COOKIE));
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert!(
            v["code"] == 400
                && v["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("Invalid request: ")
                && v.get("reason").is_none()
                && !v.to_string().contains("private-input")
        );
    }
    problem(
        &too_big,
        (413, "REQUEST_TOO_LARGE", "request body exceeds limit"),
        false,
        false,
    );
    for r in accepted.iter().chain([&max]) {
        problem(r, MISSING, true, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn session_then_browser_cookie_precedes_database_lookup_and_bearer_is_ignored() {
    let b = Binding::new().await;
    let token = encoded(SESSION, "nonexistent");
    let key = encoded(BROWSER, "client");
    let no_cookie = call(&b, API, &b.token, &["https"], &[], "{}".into()).await;
    let mut results = Vec::new();
    for (cookies, expected) in [
        (vec![token.as_str()], MISMATCH),
        (vec![key.as_str()], MISSING),
        (vec![&token, &key], MISSING),
        (vec!["oauth_pending_session=bad=", &key], MISSING),
        (vec![&token, "oauth_pending_browser_session=%"], MISMATCH),
    ] {
        results.push((exchange(&b, &cookies, "{}").await, expected));
    }
    let method = b
        .app
        .clone()
        .oneshot(Request::get(API).body(Body::empty()).unwrap())
        .await
        .unwrap();
    b.finish().await;
    assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED);
    problem(&no_cookie, MISSING, true, true);
    for (r, expected) in results {
        problem(&r, expected, true, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn validate_in_go_order_without_updating_or_consuming_sessions() {
    let b = Binding::new().await;
    b.set("backend_mode_enabled", "true").await;
    let mut observations = Vec::new();
    for (i, (set, key, expected)) in [
        (
            "consumed_at=now(), expires_at=now()-interval '1 hour'",
            "wrong",
            CONSUMED,
        ),
        ("expires_at=now()-interval '1 hour'", "wrong", EXPIRED),
        (
            "completion_code_expires_at=now()-interval '1 hour'",
            "wrong",
            EXPIRED,
        ),
        ("local_flow_state='{}'::jsonb", "wrong", MISMATCH),
        ("local_flow_state='{}'::jsonb", "browser", INVALID),
        (
            "local_flow_state='{\"completion_response\":[]}'::jsonb",
            "browser",
            INVALID,
        ),
        ("browser_session_key=''", "legacy", UNSUPPORTED),
        (
            "browser_session_key='  browser  ',completion_code_expires_at=NULL",
            " browser ",
            UNSUPPORTED,
        ),
        ("intent='bind_current_user'", "browser", UNSUPPORTED),
    ]
    .into_iter()
    .enumerate()
    {
        let p = Pending::new(&b, &format!("exchange-{i}"), "browser").await;
        b.f.db
            .execute(
                &format!("UPDATE public.pending_auth_sessions SET {set} WHERE id=$1"),
                &[&p.id],
            )
            .await
            .unwrap();
        let old = p.version(&b).await;
        let reply = exchange(
            &b,
            &[&pair(&p.token, key)],
            r#"{"adopt_display_name":true,"adopt_avatar":false}"#,
        )
        .await;
        let new = p.version(&b).await;
        p.remove(&b).await;
        observations.push((reply, expected, old == new));
    }
    b.finish().await;
    for (reply, expected, unchanged) in observations {
        assert!(unchanged);
        problem(&reply, expected, expected != UNSUPPORTED, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_first_duplicate_counts_even_for_invalid_and_oversized_values() {
    let b = Binding::new().await;
    let p = Pending::new(&b, "dupe", "browser").await;
    let valid = pair(&p.token, "browser");
    let wrong = encoded(BROWSER, "other");
    let bad = "oauth_pending_session=%";
    let large = format!("{SESSION}={}", "eA".repeat(2049));
    let mut replies = Vec::new();
    for (headers, expected) in [
        (vec![valid.as_str(), bad], UNSUPPORTED),
        (vec![bad, &valid], MISSING),
        (vec![&wrong, &valid], MISMATCH),
        (vec![&large, &valid], MISSING),
    ] {
        replies.push((exchange(&b, &headers, " ").await, expected));
    }
    let consumed = p.consumed(&b).await;
    p.remove(&b).await;
    b.finish().await;
    assert!(!consumed);
    for (r, e) in replies {
        problem(&r, e, e != UNSUPPORTED, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn twentieth_request_is_allowed_then_rate_limit_precedes_body_and_cookies() {
    let b = Binding::new().await;
    let mut results = Vec::new();
    for _ in 0..20 {
        results.push(exchange(&b, &[], "{}").await);
    }
    let limited = exchange(&b, &[], "{").await;
    let separate = b
        .app
        .clone()
        .oneshot(
            Request::post(API)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 3],
                    40124,
                ))))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    b.finish().await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers["retry-after"], "60");
    assert!(!limited.headers.contains_key(SET_COOKIE));
    assert_eq!(separate.status(), StatusCode::NOT_FOUND);
    assert_eq!(separate.headers().get_all(SET_COOKIE).iter().count(), 2);
    for r in results {
        problem(&r, MISSING, true, false);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn stalled_body_fails_without_touching_the_existing_cookies() {
    let b = Binding::new().await;
    let body = Body::from_stream(futures_util::stream::pending::<
        Result<axum::body::Bytes, std::io::Error>,
    >());
    let req = Request::post(API)
        .header("cookie", pair("session", "browser"))
        .body(body)
        .unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        b.app.clone().oneshot(req),
    )
    .await;
    b.finish().await;
    let reply = result.expect("body deadline").unwrap();
    assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
    assert!(!reply.headers().contains_key(SET_COOKIE));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn preflight_does_not_wait_for_a_row_lock_or_reuse_state_after_logout() {
    let b = Binding::new().await;
    let p = Pending::new(&b, "locked", "browser").await;
    let raw = pair(&p.token, "browser");
    let (mut db, connection) = crate::pg().connect(tokio_postgres::NoTls).await.unwrap();
    let handle = tokio::spawn(connection);
    let tx = db.transaction().await.unwrap();
    tx.query_one(
        "SELECT id FROM public.pending_auth_sessions WHERE id=$1 FOR UPDATE",
        &[&p.id],
    )
    .await
    .unwrap();
    let locked = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        exchange(&b, &[&raw], "{}"),
    )
    .await;
    tx.rollback().await.unwrap();
    drop(db);
    handle.await.unwrap().unwrap();
    let logout = call(&b, LOGOUT, "", &[], &[&raw], String::new()).await;
    let after = exchange(&b, &[&raw], "{}").await;
    p.remove(&b).await;
    b.finish().await;
    problem(
        &locked.expect("preflight must not lock the row"),
        UNSUPPORTED,
        false,
        false,
    );
    assert_eq!(logout.status, StatusCode::OK);
    problem(&after, CONSUMED, true, false);
}

#[path = "pending_suggestion.rs"]
mod suggestion;
