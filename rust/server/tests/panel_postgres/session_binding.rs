//! Session binding at the HTTP boundary, with real login and refresh rotation.
use super::{Binding, Row, StatusCode, Value, json, write::PASSWORD};
use axum::{body::Body, extract::ConnectInfo, http::Request};
use http_body_util::BodyExt;
use std::net::SocketAddr;
use tower::ServiceExt;

const AGENT: &[u8] = b"fixture browser";
const ME: &str = "/api/v1/auth/me";
const SWITCH: &str = "session_binding_enabled";
const LOGIN: &str = "/api/v1/auth/login";
const REFRESH: &str = "/api/v1/auth/refresh";

async fn send(
    app: &axum::Router,
    path: &str,
    token: &str,
    agent: &[u8],
    body: Value,
) -> (StatusCode, Value) {
    let method = if body.is_null() { "GET" } else { "POST" };
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40123))))
        .header("x-forwarded-for", "192.0.2.1")
        .header("user-agent", agent)
        .header("content-type", "application/json");
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let result = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = result.status();
    let bytes = result.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

impl Binding {
    pub(super) async fn bound_login(&self, agent: &[u8]) -> (StatusCode, Value) {
        send(
            &self.app,
            LOGIN,
            "",
            agent,
            json!({"email":self.email,"password":PASSWORD}),
        )
        .await
    }
    pub(super) async fn take_events(&self) -> Vec<Row> {
        self.f.db.query(
            "DELETE FROM public.audit_logs WHERE actor_user_id=$1 AND action='auth.session_binding.mismatch'
             RETURNING actor_email,actor_role,auth_method,method,path,status_code,client_ip,user_agent,
               (credential_masked='' AND request_body='' AND request_id='' AND extra='{}'::jsonb)",
            &[&self.id],
        ).await.unwrap()
    }
    pub(super) async fn rotate_bound(&self, login: &Value) -> (StatusCode, Value) {
        send(
            &self.app,
            REFRESH,
            "",
            AGENT,
            json!({"refresh_token":login["data"]["refresh_token"]}),
        )
        .await
    }
}
fn access(login: &Value) -> &str {
    login["data"]["access_token"].as_str().unwrap_or_default()
}
fn mismatch(result: (StatusCode, Value)) {
    assert_eq!(result.0, StatusCode::UNAUTHORIZED);
    assert_eq!(result.1["code"], "SESSION_BINDING_MISMATCH");
    assert_eq!(
        result.1["message"],
        "Session network fingerprint changed, please login again"
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn access_mismatch_revokes_the_rotated_family_not_a_second_login() {
    let b = Binding::writer(false).await;
    b.set(SWITCH, "true").await;
    let first = b.bound_login(AGENT).await;
    let second = b.bound_login(AGENT).await;
    let rotated = b.rotate_bound(&first.1).await;
    b.grant(b.id, "user").await;
    let rejected = send(&b.app, ME, access(&first.1), b"other", Value::Null).await;
    let removed = b.rotate_bound(&rotated.1).await;
    let unaffected = b.rotate_bound(&second.1).await;
    let grants = b.open_grants(b.id).await;
    b.take_events().await;
    b.finish().await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(second.0, StatusCode::OK);
    assert_eq!(rotated.0, StatusCode::OK);
    mismatch(rejected);
    assert_eq!(
        removed.0,
        StatusCode::UNAUTHORIZED,
        "mismatched family can still refresh"
    );
    assert_eq!(removed.1["reason"], "REFRESH_TOKEN_INVALID");
    assert_eq!(unaffected.0, StatusCode::OK);
    assert_eq!(grants, 1);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn mismatch_audit_uses_the_route_template_and_bounded_valid_utf8() {
    let b = Binding::writer(false).await;
    b.set(SWITCH, "true").await;
    let login = b.bound_login(AGENT).await;
    let expected = format!("browser/{}", "a".repeat(503));
    let mut agent = b" \xff".to_vec();
    agent.extend(format!("{expected}\u{4e2d}too-long").as_bytes());
    let rejected = send(
        &b.app,
        "/api/v1/usage/errors/12345?key=private",
        access(&login.1),
        &agent,
        Value::Null,
    )
    .await;
    let events = b.take_events().await;
    let email = b.email.clone();
    b.finish().await;
    mismatch(rejected);
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.get::<_, &str>(0), email);
    assert_eq!(e.get::<_, &str>(1), "user");
    assert_eq!(e.get::<_, &str>(2), "jwt");
    assert_eq!(e.get::<_, &str>(3), "GET");
    assert_eq!(e.get::<_, &str>(4), "/api/v1/usage/errors/:id");
    assert_eq!(e.get::<_, i32>(5), 401);
    assert_eq!(e.get::<_, &str>(6), "127.0.0.1");
    assert_eq!(e.get::<_, &str>(7), expected);
    assert!(e.get::<_, bool>(8));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn binding_priority_matches_jwt_middleware_before_backend_mode() {
    let b = Binding::writer(false).await;
    b.set(SWITCH, "true").await;
    let login = b.bound_login(AGENT).await;
    b.set("backend_mode_enabled", "true").await;
    let path = "/api/v1/auth/revoke-all-sessions";
    let rejected = send(
        &b.app,
        path,
        access(&login.1),
        b"other",
        json!({"password":"private"}),
    )
    .await;
    let blocked = send(&b.app, path, access(&login.1), AGENT, json!({})).await;
    let events = b.take_events().await;
    b.finish().await;
    mismatch(rejected);
    assert_eq!(blocked.0, StatusCode::FORBIDDEN);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].get::<_, &str>(3), "POST");
    assert_eq!(events[0].get::<_, &str>(4), path);
    assert!(events[0].get::<_, bool>(8));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn login_and_access_use_valid_utf8_before_hashing_the_agent() {
    let b = Binding::writer(false).await;
    b.set(SWITCH, "true").await;
    let login = b.bound_login(b"  fixture\xff browser ").await;
    let same = send(&b.app, ME, access(&login.1), AGENT, Value::Null).await;
    let rotated = b.rotate_bound(&login.1).await;
    let legacy = send(&b.app, ME, &b.token, b"unbound", Value::Null).await;
    b.set(SWITCH, "false").await;
    let off = send(&b.app, ME, access(&login.1), b"unrelated", Value::Null).await;
    let events = b.take_events().await;
    b.finish().await;
    assert_eq!(login.0, StatusCode::OK);
    assert_eq!(same.0, StatusCode::OK);
    assert_eq!(rotated.0, StatusCode::OK);
    assert_eq!(legacy.0, StatusCode::OK);
    assert_eq!(off.0, StatusCode::OK);
    assert!(events.is_empty());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn audit_lock_does_not_grant_access_or_keep_refresh_alive() {
    let mut b = Binding::writer(false).await;
    b.set(SWITCH, "true").await;
    let login = b.bound_login(AGENT).await;
    let tx = b.f.db.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL lock_timeout='1s'; LOCK TABLE public.audit_logs IN SHARE MODE")
        .await
        .unwrap();
    let blocked = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        send(&b.app, ME, access(&login.1), b"other", Value::Null),
    )
    .await;
    tx.rollback().await.unwrap();
    let refresh = b.rotate_bound(&login.1).await;
    let failed = b.take_events().await;
    let retry = send(&b.app, ME, access(&login.1), b"other", Value::Null).await;
    let recovered = b.take_events().await;
    b.finish().await;
    mismatch(blocked.expect("audit lock exceeded authentication budget"));
    assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh.1["reason"], "REFRESH_TOKEN_INVALID");
    assert!(failed.is_empty());
    mismatch(retry);
    assert_eq!(recovered.len(), 1);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn both_delete_routes_use_the_provider_template_and_the_socket_peer() {
    let b = Binding::writer(false).await;
    b.set(SWITCH, "true").await;
    let login = b.bound_login(AGENT).await;
    let mut results = Vec::new();
    for provider in ["email", "oidc"] {
        let request = Request::delete(format!(
            "/api/v1/user/account-bindings/{provider}?token=private"
        ))
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 2], 40123))))
        .header("x-forwarded-for", "127.0.0.1")
        .header("user-agent", AGENT)
        .header("authorization", format!("Bearer {}", access(&login.1)))
        .body(Body::empty())
        .unwrap();
        let response = b.app.clone().oneshot(request).await.unwrap();
        results.push(response.status());
    }
    let events = b.take_events().await;
    b.finish().await;
    assert_eq!(results, [StatusCode::UNAUTHORIZED; 2]);
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event.get::<_, &str>(3), "DELETE");
        assert_eq!(
            event.get::<_, &str>(4),
            "/api/v1/user/account-bindings/:provider"
        );
        assert_eq!(event.get::<_, &str>(6), "127.0.0.2");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_multibyte_agent_is_bounded_by_bytes_and_not_silently_discarded() {
    let b = Binding::writer(false).await;
    b.set(SWITCH, "true").await;
    let prefix = "\u{754c}".repeat(170);
    let login = b
        .bound_login(format!(" {prefix}\u{754c}a").as_bytes())
        .await;
    let same = send(&b.app, ME, access(&login.1), prefix.as_bytes(), Value::Null).await;
    let different = send(
        &b.app,
        ME,
        access(&login.1),
        "\u{4e2d}".as_bytes(),
        Value::Null,
    )
    .await;
    let events = b.take_events().await;
    b.finish().await;
    assert_eq!(same.0, StatusCode::OK);
    mismatch(different);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].get::<_, &str>(7), "\u{4e2d}");
}
