//! HTTP contract at the original Vue panel endpoints, without a database.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use sub2api_server::{application, config::RuntimeConfig};
use tower::ServiceExt;

async fn request(path: &str, header: Option<&str>) -> (StatusCode, serde_json::Value) {
    let mut r = Request::builder().uri(path);
    if let Some(h) = header {
        r = r.header("authorization", h)
    }
    let response = application(RuntimeConfig::default())
        .unwrap()
        .oneshot(r.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}
#[tokio::test]
async fn panel_auth_headers_have_original_string_error_envelopes_before_database_use() {
    for path in [
        "/api/v1/auth/me",
        "/api/v1/user/profile",
        "/api/v1/user/platform-quotas",
        "/api/v1/user/totp/status",
        "/api/v1/user/totp/verification-method",
        "/api/v1/user/api-keys/1/usage/daily",
        "/api/v1/usage",
        "/api/v1/usage?model=private-test-filter",
        "/api/v1/usage/1",
        "/api/v1/usage/invalid-id",
        "/api/v1/usage/errors",
        "/api/v1/usage/errors/1",
        "/api/v1/usage/stats",
        "/api/v1/usage/dashboard/stats",
        "/api/v1/usage/dashboard/trend",
        "/api/v1/usage/dashboard/models",
        "/api/v1/usage/dashboard/snapshot-v2",
    ] {
        for (header, code, message) in [
            (None, "UNAUTHORIZED", "Authorization header is required"),
            (Some(""), "UNAUTHORIZED", "Authorization header is required"),
            (
                Some("Basic private-test-token"),
                "INVALID_AUTH_HEADER",
                "Authorization header format must be 'Bearer {token}'",
            ),
            (
                Some("Bearer"),
                "INVALID_AUTH_HEADER",
                "Authorization header format must be 'Bearer {token}'",
            ),
            (Some("Bearer   "), "EMPTY_TOKEN", "Token cannot be empty"),
        ] {
            let (status, value) = request(path, header).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {code}");
            assert_eq!(value, serde_json::json!({"code":code,"message":message}));
            assert!(!value.to_string().contains("private-test-token"));
        }
    }
}
#[tokio::test]
async fn unconfigured_panel_never_returns_fake_profile_success() {
    let (status, value) = request("/api/v1/auth/me", Some("bEaReR synthetic-present-token")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(value["code"], "SERVICE_UNAVAILABLE");
    assert!(value.get("data").is_none());
}

#[test]
fn panel_configuration_is_opt_in_local_only_and_errors_are_redacted() {
    let make = |dsn: &str, secret: &str, mode: &str| {
        serde_json::to_vec(
            &serde_json::json!({"panel":{"database_url":dsn,"jwt_secret":secret,"run_mode":mode}}),
        )
        .unwrap()
    };
    let good = make(
        "host=127.0.0.1 port=1 user=postgres dbname=sub2api_rust_panel_test",
        "synthetic-long-secret-not-for-production",
        "standard",
    );
    assert!(
        RuntimeConfig::from_json(&good).is_ok(),
        "valid local opt-in panel config must parse without connecting"
    );
    for input in [
        make(
            "host=remote.example.invalid port=5432",
            "private-secret-not-to-echo",
            "standard",
        ),
        make("host=127.0.0.1 port=1", "", "standard"),
        make(
            "host=127.0.0.1 port=1",
            "private-secret-not-to-echo",
            "invalid-mode",
        ),
    ] {
        let error = RuntimeConfig::from_json(&input)
            .err()
            .expect("unsafe panel config must reject");
        assert!(!error.to_string().contains("private-secret-not-to-echo"));
    }
}
