//! Body-free self-service revocation, using the same router for all sessions.
use super::{Binding, StatusCode, Value, json, router_json_request};
use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use tower::ServiceExt;

const PATH: &str = "/api/v1/auth/revoke-all-sessions";

async fn post(app: axum::Router, token: &str) -> (StatusCode, Value) {
    // The Vue client does not send a JSON payload or a target user ID.
    let mut req = Request::post(PATH);
    if !token.is_empty() {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let response = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn check_revoked(result: (StatusCode, Value)) {
    assert_eq!(result.0, StatusCode::UNAUTHORIZED);
    assert_eq!(result.1["reason"], "REFRESH_TOKEN_INVALID");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn global_authentication_and_backend_mode_precede_revocation() {
    let b = Binding::writer(false).await;
    let login = b.password_login().await;
    b.grant(b.id, "user").await;
    let anonymous = post(b.app.clone(), "").await;
    let bogus = post(b.app.clone(), "not-a-session").await;
    b.set("backend_mode_enabled", "true").await;
    let blocked = post(b.app.clone(), &b.token).await;
    b.set("backend_mode_enabled", "false").await;
    let refresh = b.refresh_after(&login.1).await;
    let grants = b.open_grants(b.id).await;
    b.finish().await;
    assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.1["code"], "UNAUTHORIZED");
    assert_eq!(bogus.0, StatusCode::UNAUTHORIZED);
    assert_eq!(bogus.1["code"], "INVALID_TOKEN");
    assert_eq!(blocked.0, StatusCode::FORBIDDEN);
    assert_eq!(blocked.1["code"], 403);
    assert_eq!(grants, 1);
    assert_eq!(refresh.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn revoke_all_removes_only_current_users_sessions_and_mcp_grants() {
    let mut b = Binding::writer(false).await;
    let (other, email, _) = b.f.user("user").await;
    b.f.db.execute(
        "UPDATE public.users SET password_hash=(SELECT password_hash FROM public.users WHERE id=$1)
         WHERE id=$2",
        &[&b.id,&other],
    ).await.unwrap();
    let theirs = b.password_login_as(&email).await;
    let first = b.password_login().await;
    let second = b.password_login().await;
    let rotated = b.refresh_after(&second.1).await;
    b.grant(b.id, "user").await;
    b.grant(b.id, "admin").await;
    b.grant(other, "user").await;
    let snapshot =
        b.f.db
            .query_one("SELECT xmin::text FROM public.users WHERE id=$1", &[&b.id])
            .await
            .unwrap();
    let access = first.1["data"]["access_token"].as_str().unwrap_or_default();
    let result = post(b.app.clone(), access).await;
    let stamps =
        b.f.db
            .query(
                "SELECT id,revoked_at FROM public.mcp_oauth_grants WHERE user_id=$1 ORDER BY id",
                &[&b.id],
            )
            .await
            .unwrap();
    let one = b.refresh_after(&first.1).await;
    let two = b.refresh_after(&rotated.1).await;
    let repeat = router_json_request(
        b.app.clone(),
        "POST",
        PATH,
        access,
        json!({"user_id":other,"scope":"admin"}),
    )
    .await;
    let revoked =
        b.f.db
            .query(
                "SELECT id,revoked_at FROM public.mcp_oauth_grants WHERE user_id=$1 ORDER BY id",
                &[&b.id],
            )
            .await
            .unwrap();
    let preserved =
        b.f.db
            .query_one(
                "SELECT xmin::text,
            (SELECT count(*) FROM public.auth_identities WHERE user_id=$1 AND provider_type='oidc')
         FROM public.users WHERE id=$1",
                &[&b.id],
            )
            .await
            .unwrap();
    let remaining = b.open_grants(other).await;
    let untouched = b.refresh_after(&theirs.1).await;
    let profile =
        router_json_request(b.app.clone(), "GET", "/api/v1/auth/me", access, Value::Null).await;
    let next = b.password_login().await;
    let renewed = b.refresh_after(&next.1).await;
    b.finish().await;
    assert_eq!(result.0, StatusCode::OK);
    for body in [result.1, repeat.1] {
        assert_eq!(body["code"], 0);
        assert_eq!(body["message"], "success");
        assert!(
            body["data"]
                == json!({"message":"All sessions have been revoked. Please log in again."})
        );
    }
    assert_eq!(repeat.0, StatusCode::OK);
    assert_eq!(rotated.0, StatusCode::OK);
    assert_eq!(stamps.len(), 2);
    assert_eq!(revoked.len(), 2);
    for (before, after) in stamps.iter().zip(&revoked) {
        let stamp = before.get::<_, Option<std::time::SystemTime>>(1);
        assert!(stamp.is_some());
        assert_eq!(before.get::<_, &str>(0), after.get::<_, &str>(0));
        assert_eq!(stamp, after.get::<_, Option<std::time::SystemTime>>(1));
    }
    assert_eq!(
        snapshot.get::<_, &str>(0),
        preserved.get::<_, &str>(0),
        "must not rewrite the user row"
    );
    assert_eq!(preserved.get::<_, i64>(1), 1);
    assert_eq!(remaining, 1);
    check_revoked(one);
    check_revoked(two);
    assert_eq!(untouched.0, StatusCode::OK);
    assert_eq!(profile.0, StatusCode::OK);
    assert_eq!(renewed.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn mcp_timeout_reports_failure_after_clearing_refresh_and_can_be_retried() {
    let mut b = Binding::writer(false).await;
    let login = b.password_login().await;
    let grant = b.grant(b.id, "user").await;
    b.grant(b.id, "admin").await;
    let tx = b.f.db.transaction().await.unwrap();
    tx.query_one(
        "SELECT id FROM public.mcp_oauth_grants WHERE id=$1 FOR UPDATE",
        &[&grant],
    )
    .await
    .unwrap();
    let result = post(b.app.clone(), &b.token).await;
    tx.rollback().await.unwrap();
    let count = b.open_grants(b.id).await;
    let refresh = b.refresh_after(&login.1).await;
    let retry = post(b.app.clone(), &b.token).await;
    let left = b.open_grants(b.id).await;
    b.finish().await;
    assert_eq!(result.0, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(result.1["code"], 500);
    assert_eq!(result.1["message"], "Failed to revoke sessions");
    assert_eq!(count, 2);
    check_revoked(refresh);
    assert_eq!(retry.0, StatusCode::OK);
    assert_eq!(left, 0);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn revoke_waits_for_mcp_authorization_and_observes_its_commit() {
    use std::time::Duration;
    let mut b = Binding::writer(false).await;
    let login = b.password_login().await;
    let id = b.id;
    let tx = b.f.db.transaction().await.unwrap();
    // The Go grant creation path owns the same row until its INSERT commits.
    tx.query_one("SELECT id FROM public.users WHERE id=$1 FOR UPDATE", &[&id])
        .await
        .unwrap();
    let issuer = async {
        let waiting = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let blocked: bool = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks
                     WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok();
        // No sleep-based ordering: this refresh happens while revoke is blocked.
        let refresh = router_json_request(
            b.app.clone(),
            "POST",
            "/api/v1/auth/refresh",
            "",
            json!({"refresh_token":login.1["data"]["refresh_token"]}),
        )
        .await;
        tx.execute(
            "INSERT INTO public.mcp_oauth_grants(id,client_id,client_name,user_id,token_version,resource,scope,created_at,expires_at)
             VALUES($1,'fixture','fixture',$2,0,'https://example.invalid/mcp','user',now(),now()+interval '1 day')",
            &[&format!("test-in-flight-{id}"),&id],
        ).await.unwrap();
        tx.commit().await.unwrap();
        (waiting, refresh)
    };
    let (result, (waiting, refresh)) = tokio::join!(post(b.app.clone(), &b.token), issuer);
    let marked: bool =
        b.f.db
            .query_one(
                "SELECT revoked_at IS NOT NULL FROM public.mcp_oauth_grants WHERE user_id=$1",
                &[&id],
            )
            .await
            .unwrap()
            .get(0);
    b.finish().await;
    assert!(waiting, "revocation did not wait for grant owner");
    assert_eq!(result.0, StatusCode::OK);
    assert!(marked);
    check_revoked(refresh);
}
