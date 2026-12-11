//! Socket-free HTTP contracts: no fake authenticated users and no credentials in errors.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use sub2api_server::{application, config::RuntimeConfig};
use tower::ServiceExt;

async fn post(path: &str, body: &str) -> (StatusCode, serde_json::Value) {
    let response = application(RuntimeConfig::default())
        .unwrap()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}
#[tokio::test]
async fn login_validates_required_fields_before_attempting_database() {
    for body in [
        "{}",
        r#"{"email":"alice@example.test"}"#,
        r#"{"email":"invalid","password":"private-password"}"#,
        r#"{"email":"alice@example.test","password":""}"#,
    ] {
        let (status, value) = post("/api/v1/auth/login", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["code"], 400);
        assert!(
            value["message"]
                .as_str()
                .unwrap()
                .starts_with("Invalid request: ")
        );
        assert!(value.get("data").is_none());
        assert!(!value.to_string().contains("private-password"));
    }
}
#[tokio::test]
async fn configured_login_credentials_never_authenticate_without_database() {
    let (status, value) = post(
        "/api/v1/auth/login",
        r#"{"email":"alice@example.test","password":"private-password"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        value,
        serde_json::json!({"code":503,"reason":"SERVICE_UNAVAILABLE","message":"service temporarily unavailable"})
    );
}
#[tokio::test]
async fn refresh_requires_a_nonempty_token_and_never_returns_fake_pair() {
    for body in ["{}", r#"{"refresh_token":""}"#] {
        let (status, value) = post("/api/v1/auth/refresh", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["code"], 400);
    }
    let (status, value) = post(
        "/api/v1/auth/refresh",
        r#"{"refresh_token":"rt_synthetic-private-token"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(value.get("data").is_none());
    assert!(!value.to_string().contains("synthetic-private-token"));
}
fn disconnected_panel() -> RuntimeConfig {
    RuntimeConfig { panel: Some(serde_json::from_value(serde_json::json!({"database_url":"host=127.0.0.1 port=1 user=postgres dbname=sub2api_rust_panel_test","jwt_secret":"synthetic-auth-test-secret-not-production","run_mode":"standard"})).unwrap()), ..RuntimeConfig::default() }
}
#[tokio::test]
async fn login_and_refresh_limits_are_outer_and_use_original_rate_error_body() {
    for (path, limit) in [("/api/v1/auth/login", 20), ("/api/v1/auth/refresh", 30)] {
        let app = application(disconnected_panel()).unwrap();
        for _ in 0..limit {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], "60");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"error":"rate limit exceeded","message":"Too many requests, please try again later"})
        );
    }
}
#[tokio::test]
async fn logout_with_oauth_cookie_fails_explicitly_instead_of_claiming_revoke() {
    let response = application(RuntimeConfig::default())
        .unwrap()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/logout")
                .header("cookie", "oauth_pending_session=synthetic")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
}
#[tokio::test]
async fn registration_is_explicitly_unsupported_not_fake_success() {
    let (status, value) = post(
        "/api/v1/auth/register",
        r#"{"email":"alice@example.test","password":"123456"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(value["code"], 501);
    assert!(value.get("data").is_none());
}
