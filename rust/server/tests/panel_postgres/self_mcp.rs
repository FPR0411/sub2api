use super::*;
use axum::http::{Method, header};
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;

const CONFIG: &str = "/api/v1/user/mcp/config";
const GRANTS: &str = "/api/v1/user/mcp/grants";
const AUTHORIZE: &str = "/api/v1/user/mcp/authorize";

async fn request(method: Method, path: &str, token: &str) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::USER_AGENT, "sub2api-rust-panel-test/1.0")
        .header(header::HOST, "untrusted.example.invalid")
        .header("x-forwarded-host", "untrusted.example.invalid")
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = application(panel_config())
        .unwrap()
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    assert_ne!(status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
    if status.is_success() || status == StatusCode::SERVICE_UNAVAILABLE {
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    }
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn list(token: &str) -> Vec<Value> {
    let (status, body) = request(Method::GET, GRANTS, token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["code"], 0);
    body["data"].as_array().unwrap().clone()
}

async fn check_mcp(f: &mut Fixture) {
    let (user, email, version) = f.user("user").await;
    let token = signed_token(user, &email, "user", version);
    let (other, email, other_version) = f.user("admin").await;
    let admin = signed_token(other, &email, "admin", other_version);
    let owned = format!("owned-{user}");
    let stale = format!("stale-{user}");
    let demoted = format!("demoted-{user}");
    let foreign = format!("foreign-{other}");
    let revoke = format!("{GRANTS}/{owned}");
    for (method, path) in [
        (Method::GET, CONFIG),
        (Method::GET, GRANTS),
        (Method::DELETE, revoke.as_str()),
        (Method::GET, AUTHORIZE),
        (Method::POST, AUTHORIZE),
    ] {
        assert_eq!(
            request(method, path, "bad").await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    // The default disposable deployment does not opt in to MCP. Client headers
    // never supply a resource URL, and the deployment gate precedes input parsing.
    for (method, path) in [
        (Method::GET, CONFIG),
        (Method::GET, AUTHORIZE),
        (Method::POST, AUTHORIZE),
    ] {
        let (status, body) = request(method, path, &token).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            json!({
                "code":503,"message":"MCP is disabled; set MCP_PUBLIC_URL to enable it"
            })
        );
    }
    let configured = |url: &str| {
        let mut cfg = panel_config();
        cfg.panel.as_mut().unwrap().mcp_public_url = Some(url.to_owned());
        cfg
    };
    let enabled = " HTTPS://MCP.Example.COM:8443/api/v1/mcp ";
    for (url, expected) in [
        (enabled, "https://mcp.example.com:8443/api/v1/mcp"),
        (
            "http://[::1]:8080/api/v1/mcp",
            "http://[::1]:8080/api/v1/mcp",
        ),
    ] {
        let (status, body) =
            panel_request_with_config(configured(url), Method::GET, CONFIG, &token, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"], json!({"resource":expected}));
    }
    for url in [
        "http://localhost.example.com/api/v1/mcp",
        "https://user@example.com/api/v1/mcp",
        "https://example.com/api/v1/%6dcp",
        "https://example.com:65536/api/v1/mcp",
        "https://example.com/api/v1/mcp?",
    ] {
        let (status, body) =
            panel_request_with_config(configured(url), Method::GET, CONFIG, &token, "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body["message"],
            "MCP public URL is not configured correctly"
        );
    }
    for method in [Method::GET, Method::POST] {
        let (status, body) =
            panel_request_with_config(configured(enabled), method, AUTHORIZE, &token, "").await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(body["code"], 501);
        assert!(body.get("data").is_none());
    }
    assert!(list(&token).await.is_empty());
    f.db.execute(
        "INSERT INTO public.mcp_oauth_grants
          (id,client_id,client_name,user_id,token_version,resource,scope,read_only,created_at,expires_at)
         VALUES ($1,'client','current',$5,$6,'private','user',false,now(),now()+interval '1 day'),
                ($2,'client','old',$5,$7,'private','user',true,now()-interval '2 days',now()-interval '1 day'),
                ($3,'client','former admin',$5,$6,'private','admin',true,now()-interval '3 days',now()+interval '1 day'),
                ($4,'client','foreign',$8,$9,'private','admin',true,now(),now()+interval '1 day')",
        &[&owned, &stale, &demoted, &foreign, &user, &version, &(version ^ 1), &other, &other_version],
    ).await.unwrap();
    let grants = list(&token).await;
    assert_eq!(grants.len(), 3);
    assert!(grants[0]["created_at"].is_string());
    assert!(grants[0]["expires_at"].is_string());
    assert_eq!(
        grants[0],
        json!({
            "id":owned,"client_id":"client","client_name":"current","scope":"user",
            "read_only":false,"invalidated":false,"last_used_at":null,"revoked_at":null,
            "created_at":grants[0]["created_at"],"expires_at":grants[0]["expires_at"]
        })
    );
    assert_eq!(grants[1]["id"], stale);
    assert_eq!(grants[1]["invalidated"], true);
    assert_eq!(grants[2]["id"], demoted);
    assert_eq!(grants[2]["invalidated"], true);
    let admin_grants = list(&admin).await;
    assert_eq!(admin_grants.len(), 1);
    assert_eq!(admin_grants[0]["invalidated"], false);
    let missing = (
        StatusCode::NOT_FOUND,
        json!({
            "code":404,"reason":"MCP_GRANT_NOT_FOUND","message":"MCP authorization not found"
        }),
    );
    assert_eq!(request(Method::DELETE, &revoke, &admin).await, missing);
    assert_eq!(
        request(Method::DELETE, &format!("{GRANTS}/missing-{user}"), &token).await,
        missing
    );
    assert_eq!(list(&token).await, grants);
    let ok = (
        StatusCode::OK,
        json!({"code":0,"message":"success","data":{"revoked":true}}),
    );
    assert_eq!(request(Method::DELETE, &revoke, &token).await, ok);
    let revoked = list(&token).await;
    assert!(revoked[0]["revoked_at"].is_string());
    assert_eq!(revoked[0]["invalidated"], false);
    assert_eq!(revoked[1..], grants[1..]);
    assert_eq!(request(Method::DELETE, &revoke, &token).await, ok);
    assert_eq!(list(&token).await, revoked);
    assert_eq!(list(&admin).await, admin_grants);
    let audits: i64 = f.db.query_one(
        "SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND action='user.mcp.revoke'
         AND path='/api/v1/user/mcp/grants/:id' AND method='DELETE' AND status_code=200", &[&user],
    ).await.unwrap().get(0);
    assert_eq!(audits, 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_mcp_still_lists_and_revokes_only_owned_grants() {
    let mut f = Fixture::new().await;
    let result = AssertUnwindSafe(check_mcp(&mut f)).catch_unwind().await;
    let cleanup =
        f.db.execute(
            "DELETE FROM public.mcp_oauth_grants WHERE user_id=ANY($1)",
            &[&f.users],
        )
        .await;
    let audits =
        f.db.execute(
            "DELETE FROM public.audit_logs WHERE actor_user_id=ANY($1)",
            &[&f.users],
        )
        .await;
    f.cleanup().await;
    cleanup.unwrap();
    audits.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
