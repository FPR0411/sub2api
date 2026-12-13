//! Bound browser handoff and cleanup; do not print any bearer or cookie values.
use super::{Binding, StatusCode, Value, json};
use axum::{
    body::Body,
    http::{HeaderMap, Request, header::SET_COOKIE},
};
use http_body_util::BodyExt;
use tower::ServiceExt;

#[path = "oauth_logout.rs"]
mod oauth_logout;
#[path = "pending_exchange.rs"]
mod pending_exchange;

const ISSUE: &str = "/api/v1/auth/oauth/bind-token";
const LOGOUT: &str = "/api/v1/auth/logout";
const NAME: &str = "oauth_bind_access_token";

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

async fn call(
    b: &Binding,
    path: &str,
    token: &str,
    proto: &[&str],
    cookies: &[&str],
    body: String,
) -> Reply {
    // Router::oneshot has no socket metadata by default. Model a real
    // connection so a bound login can be compared with a distinct origin.
    let mut req = Request::post(path)
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 2],
            40124,
        ))))
        .header("user-agent", "handoff browser")
        .header("content-type", "application/json");
    if !token.is_empty() {
        req = req.header("authorization", format!("bEaReR   {token}  "));
    }
    for value in proto {
        req = req.header("x-forwarded-proto", *value);
    }
    for cookie in cookies {
        req = req.header("cookie", *cookie);
    }
    let response = b
        .app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}

fn cookie(reply: &Reply, token: &str, secure: bool) {
    let values: Vec<_> = reply
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|v| v.as_bytes().starts_with(b"oauth_bind_access_token="))
        .collect();
    assert_eq!(values.len(), 1, "expected one binding cookie");
    let header = values[0];
    assert!(header.is_sensitive(), "do not log cookie credentials");
    let mut parts = header.to_str().unwrap().split(';').map(str::trim);
    assert!(
        parts
            .next()
            .is_some_and(|pair| pair == format!("{NAME}={token}"))
    );
    let mut attrs: Vec<_> = parts.collect();
    let mut expected = vec![
        "Path=/api/v1/auth/oauth",
        "HttpOnly",
        "SameSite=Lax",
        if token.is_empty() {
            "Max-Age=0"
        } else {
            "Max-Age=600"
        },
    ];
    if secure {
        expected.push("Secure");
    }
    attrs.sort_unstable();
    expected.sort_unstable();
    assert!(attrs == expected, "cookie attributes or host scope differ");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn real_login_handoff_uses_the_authorized_jwt_only_and_returns_no_content() {
    let b = Binding::writer(false).await;
    let login = b.password_login().await;
    let token = login.1["data"]["access_token"].as_str().unwrap_or_default();
    let handoff = call(
        &b,
        ISSUE,
        token,
        &[],
        &["oauth_bind_access_token=ignored"],
        String::new(),
    )
    .await;
    let replaced = call(
        &b,
        ISSUE,
        token,
        &[" HtTpS "],
        &[],
        json!({"token":"ignore","user_id":-1}).to_string(),
    )
    .await;
    let refresh = b.refresh_after(&login.1).await;
    let events: i64 =
        b.f.db
            .query_one(
                "SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND path=$2",
                &[&b.id, &ISSUE],
            )
            .await
            .unwrap()
            .get(0);
    b.finish().await;
    assert_eq!(login.0, StatusCode::OK);
    for (reply, secure) in [(handoff, false), (replaced, true)] {
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        assert!(reply.body.is_empty());
        assert!(reply.headers.get("location").is_none());
        assert_eq!(reply.headers.get_all(SET_COOKIE).iter().count(), 1);
        cookie(&reply, token, secure);
    }
    assert_eq!(refresh.0, StatusCode::OK);
    assert_eq!(events, 0);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cookie_cannot_replace_authentication_and_rejected_requests_never_issue_one() {
    let b = Binding::writer(false).await;
    let supplied = format!("{NAME}={}", b.token);
    let missing = call(&b, ISSUE, "", &[], &[&supplied], String::new()).await;
    let invalid = call(&b, ISSUE, "bad", &[], &[], String::new()).await;
    b.set("backend_mode_enabled", "true").await;
    let blocked = call(&b, ISSUE, &b.token, &[], &[], String::new()).await;
    b.set("backend_mode_enabled", "false").await;
    b.f.db
        .execute(
            "UPDATE public.users SET password_hash='changed-synthetic' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let stale = call(&b, ISSUE, &b.token, &[], &[], String::new()).await;
    b.finish().await;
    for (reply, status, code) in [
        (missing, 401, json!("UNAUTHORIZED")),
        (invalid, 401, json!("INVALID_TOKEN")),
        (blocked, 403, json!(403)),
        (stale, 401, json!("TOKEN_REVOKED")),
    ] {
        assert_eq!(reply.status.as_u16(), status);
        assert!(!reply.headers.contains_key(SET_COOKIE));
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["code"], code);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_secure_hint_can_only_tighten_the_cookie_on_mixed_proxy_requests() {
    let b = Binding::new().await;
    let token = b.token.clone();
    let https = call(
        &b,
        "https://example.invalid/api/v1/auth/oauth/bind-token",
        &token,
        &["http"],
        &[],
        String::new(),
    )
    .await;
    let chain = call(&b, ISSUE, &token, &["https, http"], &[], String::new()).await;
    let repeated = call(&b, ISSUE, &token, &["http", "HTTPS"], &[], String::new()).await;
    b.finish().await;
    for result in [https, chain, repeated] {
        assert_eq!(result.status, StatusCode::NO_CONTENT);
        cookie(&result, &token, true);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn logout_expires_the_scoped_cookie_even_when_the_browser_does_not_send_it() {
    let b = Binding::writer(false).await;
    let login = b.password_login().await;
    let bare = call(&b, LOGOUT, "", &[], &[], String::new()).await;
    let payload = json!({"refresh_token":login.1["data"]["refresh_token"]}).to_string();
    let normal = call(
        &b,
        LOGOUT,
        "",
        &["https"],
        &["theme=dark; oauth_bind_access_token=synthetic"],
        payload,
    )
    .await;
    let refresh = b.refresh_after(&login.1).await;
    b.finish().await;
    for (reply, secure) in [(bare, false), (normal, true)] {
        assert_eq!(reply.status, StatusCode::OK);
        cookie(&reply, "", secure);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["data"]["message"], "Logged out successfully");
    }
    assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh.1["reason"], "REFRESH_TOKEN_INVALID");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unfinished_oauth_logout_is_explicit_but_still_revokes_the_submitted_refresh() {
    let b = Binding::writer(false).await;
    let login = b.password_login().await;
    let payload = json!({"refresh_token":login.1["data"]["refresh_token"]}).to_string();
    let pending = call(
        &b,
        LOGOUT,
        "",
        &[],
        &[
            "oauth_bind_access_token=test",
            "theme=dark; oauth_pending_session=synthetic; oauth_promo_code=synthetic",
        ],
        payload,
    )
    .await;
    let provider = call(
        &b,
        LOGOUT,
        "",
        &[],
        &["dingtalk_oauth_state=synthetic"],
        String::new(),
    )
    .await;
    let refresh = b.refresh_after(&login.1).await;
    b.finish().await;
    for reply in [pending, provider] {
        assert_eq!(reply.status, StatusCode::NOT_IMPLEMENTED);
        cookie(&reply, "", false);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["reason"], "OAUTH_LOGOUT_UNSUPPORTED");
    }
    assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh.1["reason"], "REFRESH_TOKEN_INVALID");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unrelated_cookie_names_and_values_do_not_block_logout() {
    let b = Binding::new().await;
    let other = call(
        &b,
        LOGOUT,
        "",
        &[],
        &[
            "other_oauth_theme=blue; ui=oauth_pending_session",
            "oauth_preferences=dark",
        ],
        String::new(),
    )
    .await;
    let browser = call(
        &b,
        LOGOUT,
        "",
        &[],
        &["ui=light; oauth_pending_browser_session=synthetic; email_oauth_provider=test"],
        String::new(),
    )
    .await;
    b.finish().await;
    assert_eq!(other.status, StatusCode::OK);
    cookie(&other, "", false);
    assert_eq!(browser.status, StatusCode::NOT_IMPLEMENTED);
    cookie(&browser, "", false);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_session_binding_denies_handoff_and_burns_the_bound_refresh() {
    let b = Binding::writer(false).await;
    b.set("session_binding_enabled", "true").await;
    let login = b.bound_login(b"fixture browser").await;
    let token = login.1["data"]["access_token"].as_str().unwrap_or_default();
    let reply = call(&b, ISSUE, token, &["https"], &[], String::new()).await;
    let refresh = b.rotate_bound(&login.1).await;
    let rows = b.take_events().await;
    b.finish().await;
    assert_eq!(login.0, StatusCode::OK);
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(!reply.headers.contains_key(SET_COOKIE));
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["code"], "SESSION_BINDING_MISMATCH");
    assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh.1["reason"], "REFRESH_TOKEN_INVALID");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, &str>(4), ISSUE);
    assert!(rows[0].get::<_, bool>(8));
}
