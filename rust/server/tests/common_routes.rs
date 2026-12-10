//! Original common endpoints: setup status, event logging ack, health/readiness.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use sub2api_server::{application, config::RuntimeConfig};
use tower::ServiceExt;

async fn call(method: &str, path: &str) -> (StatusCode, String) {
    let response = application(RuntimeConfig::default())
        .unwrap()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn setup_status_reports_completed_install_like_the_original() {
    let (status, body) = call("GET", "/setup/status").await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"code":0,"data":{"needs_setup":false,"step":"completed"}})
    );
}

#[tokio::test]
async fn event_logging_batch_is_acknowledged_with_an_empty_200() {
    let (status, body) = call("POST", "/api/event_logging/batch").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty(), "original returns no body: {body}");
}

#[tokio::test]
async fn health_and_readiness_keep_their_documented_contracts() {
    let (status, body) = call("GET", "/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"status":"ok"}"#);
    let (status, body) = call("GET", "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["error"]["code"], "not_ready");
}
