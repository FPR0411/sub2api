//! URL preparation is authenticated but does not begin a provider handshake.
use super::{Binding, StatusCode, Value, json};
use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use tower::ServiceExt;

const START: &str = "/api/v1/user/auth-identities/bind/start";
const ACTION: &str = "user.auth_identities.bind.start.create";

async fn post(app: &axum::Router, token: &str, body: String) -> (StatusCode, Value) {
    let mut request = Request::post(START).header("content-type", "application/json");
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    assert!(response.headers().get("location").is_none());
    assert!(response.headers().get("set-cookie").is_none());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
async fn prepare(b: &Binding, body: Value) -> (StatusCode, Value) {
    post(&b.app, &b.token, body.to_string()).await
}

async fn finish(b: Binding) -> Vec<i32> {
    let rows =
        b.f.db
            .query(
                "DELETE FROM public.audit_logs WHERE actor_user_id=$1 AND action=$2
         RETURNING status_code,method,path,auth_method,actor_role,
           request_body='' AND credential_masked='' AND extra='{}'::jsonb",
                &[&b.id, &ACTION],
            )
            .await
            .unwrap();
    b.finish().await;
    let mut statuses: Vec<i32> = rows
        .iter()
        .map(|row| {
            assert_eq!(row.get::<_, &str>(1), "POST");
            assert_eq!(row.get::<_, &str>(2), START);
            assert_eq!(row.get::<_, &str>(3), "jwt");
            assert_eq!(row.get::<_, &str>(4), "user");
            assert!(row.get::<_, bool>(5));
            row.get(0)
        })
        .collect();
    statuses.sort_unstable();
    statuses
}

fn success(result: (StatusCode, Value), provider: &str, redirect: &str) {
    assert_eq!(result.0, StatusCode::OK);
    let url = format!(
        "/api/v1/auth/oauth/{provider}/bind/start?intent=bind_current_user&redirect={redirect}"
    );
    assert_eq!(
        result.1,
        json!({"code":0,"message":"success","data":{
            "provider":provider,"authorize_url":url,"method":"GET","use_browser_redirect":true
        }})
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn returns_a_local_get_url_without_changing_identities_sessions_or_grants() {
    let b = Binding::writer(false).await;
    let login = b.password_login().await;
    b.grant(b.id, "user").await;
    async fn snapshot(b: &Binding) -> String {
        b.f.db
            .query_one(
                "SELECT json_build_array(u.xmin::text,
              (SELECT json_agg(ARRAY[id::text,xmin::text] ORDER BY id)
               FROM public.auth_identities WHERE user_id=u.id),
              (SELECT count(*) FROM public.pending_auth_sessions WHERE target_user_id=u.id))::text
             FROM public.users u WHERE id=$1",
                &[&b.id],
            )
            .await
            .unwrap()
            .get(0)
    }
    let before = snapshot(&b).await;
    let linux = prepare(&b, json!({"provider":" LiNuXdO \t"})).await;
    let oidc = prepare(&b, json!({"provider":"OIDC","redirect_to":null})).await;
    let wechat = prepare(
        &b,
        json!({"provider":"wechat","redirect_to":"/settings/profile","mode":"open"}),
    )
    .await;
    let ding = prepare(
        &b,
        json!({"provider":"dingtalk","intent":"login","redirect_to":"  ","user_id":-1}),
    )
    .await;
    let after = snapshot(&b).await;
    let grants = b.open_grants(b.id).await;
    let refresh = b.refresh_after(&login.1).await;
    let audit = finish(b).await;
    for (response, provider) in [
        (linux, "linuxdo"),
        (oidc, "oidc"),
        (wechat, "wechat"),
        (ding, "dingtalk"),
    ] {
        success(response, provider, "%2Fsettings%2Fprofile");
    }
    assert_eq!(before, after);
    assert_eq!(grants, 1);
    assert_eq!(refresh.0, StatusCode::OK);
    assert_eq!(audit, [200; 4]);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn go_query_encoding_roundtrips_a_single_nested_redirect_and_limits_bytes() {
    let b = Binding::new().await;
    let nested = prepare(
        &b,
        json!({"provider":"oidc","redirect_to":" /profile?q=\u{4e2d} +%2F&intent=login#~* "}),
    )
    .await;
    let limit = format!("/{}a", "\u{4e2d}".repeat(682));
    let allowed = prepare(&b, json!({"provider":"wechat","redirect_to":limit})).await;
    let over = prepare(
        &b,
        json!({"provider":"wechat","redirect_to":format!("{limit}b")}),
    )
    .await;
    let audit = finish(b).await;
    success(
        nested,
        "oidc",
        "%2Fprofile%3Fq%3D%E4%B8%AD+%2B%252F%26intent%3Dlogin%23~%2A",
    );
    success(
        allowed,
        "wechat",
        &format!("%2F{}a", "%E4%B8%AD".repeat(682)),
    );
    assert_eq!(over.0, StatusCode::BAD_REQUEST);
    assert_eq!(over.1["reason"], "IDENTITY_REDIRECT_INVALID");
    assert_eq!(audit, [200, 200, 400]);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn rejects_non_providers_before_unsafe_redirects_and_omits_input_from_audit() {
    let b = Binding::new().await;
    let mut invalid = Vec::new();
    for provider in ["email", "  ", "not-enabled", "oidc/start"] {
        invalid.push(
            prepare(
                &b,
                json!({"provider":provider,"redirect_to":"//example.invalid"}),
            )
            .await,
        );
    }
    let mut rejected = Vec::new();
    for redirect in [
        "profile",
        "https://example.invalid",
        " //example.invalid",
        "/\\example.invalid",
        "/\r\ntest",
        "/\t/example.invalid",
        "/a\0b",
    ] {
        rejected.push(prepare(&b, json!({"provider":"linuxdo","redirect_to":redirect})).await);
    }
    let audit = finish(b).await;
    for result in invalid {
        assert_eq!(result.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            result.1,
            json!({"code":400,"reason":"IDENTITY_PROVIDER_INVALID","message":"identity provider is invalid"})
        );
    }
    for result in rejected {
        assert_eq!(result.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            result.1,
            json!({"code":400,"reason":"IDENTITY_REDIRECT_INVALID","message":"identity redirect path is invalid"})
        );
    }
    assert_eq!(audit, [400; 11]);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn global_authentication_precedes_body_and_bad_requests_are_audited() {
    let b = Binding::new().await;
    let anon = post(&b.app, "", "{".into()).await;
    let bad = post(&b.app, "invalid", "a".repeat(16385)).await;
    b.set("backend_mode_enabled", "true").await;
    let blocked = post(&b.app, &b.token, "{".into()).await;
    b.set("backend_mode_enabled", "false").await;
    let mut errors = Vec::new();
    for payload in [
        "{",
        "{}",
        r#"{"provider":null}"#,
        r#"{"provider":""}"#,
        r#"{"provider":1}"#,
        r#"{"provider":"oidc","redirect_to":[]}"#,
    ] {
        errors.push(post(&b.app, &b.token, payload.into()).await);
    }
    let too_large = post(&b.app, &b.token, "a".repeat(16385)).await;
    let audit = finish(b).await;
    assert_eq!(anon.0, StatusCode::UNAUTHORIZED);
    assert_eq!(anon.1["code"], "UNAUTHORIZED");
    assert_eq!(bad.0, StatusCode::UNAUTHORIZED);
    assert_eq!(blocked.0, StatusCode::FORBIDDEN);
    for result in errors {
        assert_eq!(result.0, StatusCode::BAD_REQUEST);
        assert_eq!(result.1["code"], 400);
        assert!(
            result.1["message"]
                .as_str()
                .is_some_and(|s| s.starts_with("Invalid request: "))
        );
        assert!(result.1.get("reason").is_none());
    }
    assert_eq!(too_large.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(audit, [400, 400, 400, 400, 400, 400, 413]);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn audit_contention_does_not_change_preparation_or_poison_the_next_request() {
    let mut b = Binding::new().await;
    let tx = b.f.db.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL lock_timeout='1s'; LOCK TABLE public.audit_logs IN SHARE MODE")
        .await
        .unwrap();
    let blocked = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        post(
            &b.app,
            &b.token,
            json!({"provider":"oidc","redirect_to":"/profile"}).to_string(),
        ),
    )
    .await;
    tx.rollback().await.unwrap();
    let next = prepare(&b, json!({"provider":"email"})).await;
    let audit = finish(b).await;
    success(
        blocked.expect("audit exceeded the lock budget"),
        "oidc",
        "%2Fprofile",
    );
    assert_eq!(next.0, StatusCode::BAD_REQUEST);
    assert_eq!(audit, [400]);
}
