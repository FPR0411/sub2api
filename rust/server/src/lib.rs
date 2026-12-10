pub mod cli;
pub mod config;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;

struct AppState {
    config: config::RuntimeConfig,
    key_hashes: Vec<[u8; 32]>,
}

pub fn application(mut config: config::RuntimeConfig) -> Result<Router, config::ConfigError> {
    config.validate()?;
    let key_hashes = config
        .api_keys
        .drain(..)
        .map(|key| Sha256::digest(key.as_bytes()).into())
        .collect();
    let state = Arc::new(AppState { config, key_hashes });
    Ok(Router::new()
        .route(
            "/health",
            get(|| async { Json(serde_json::json!({"status":"ok"})) }),
        )
        .route(
            "/readyz",
            get(|| async {
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "not_ready",
                    "Experimental backend is not yet ready for production traffic",
                )
            }),
        )
        .route("/v1/chat/completions", post(relay))
        .with_state(state))
}

fn api_error(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({"error":{"message":message,"type":"gateway_error","code":code}})),
    )
        .into_response()
}

fn authorized(request: &Request<Body>, state: &AppState) -> bool {
    let Some(value) = request
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, key)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") || key.is_empty() || key.len() > 4096 {
        return false;
    }
    let hash: [u8; 32] = Sha256::digest(key.as_bytes()).into();
    let mut matched = 0u8;
    for expected in &state.key_hashes {
        matched |= hash.ct_eq(expected).unwrap_u8();
    }
    matched == 1
}

async fn relay(State(state): State<Arc<AppState>>, request: Request<Body>) -> Response {
    if !authorized(&request, &state) {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "Invalid or missing API key",
        );
    }
    if state.config.upstream_base_url.is_none() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_upstream",
            "No upstream is configured",
        );
    }
    api_error(
        StatusCode::NOT_IMPLEMENTED,
        "not_implemented",
        "Relay and usage settlement are under development",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_has_original_sub2api_contract_without_database_or_credentials() {
        let response = application(config::RuntimeConfig::default())
            .unwrap()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"status":"ok"})
        );
    }

    fn local_config() -> config::RuntimeConfig {
        let mut config = config::RuntimeConfig::default();
        config
            .api_keys
            .push("sk-local-test-0000000000000000".into());
        config
    }

    #[tokio::test]
    async fn missing_key_is_denied_before_relaying_or_reading_large_body() {
        let response = application(local_config())
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("content-length", "999999999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn incorrect_key_is_denied_without_echoing_secrets() {
        let response = application(local_config())
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("authorization", "Bearer never-echo-this-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!String::from_utf8_lossy(&bytes).contains("never-echo"));
    }

    #[tokio::test]
    async fn valid_key_with_no_upstream_fails_explicitly() {
        let response = application(local_config())
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header("authorization", "Bearer sk-local-test-0000000000000000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn readiness_does_not_claim_upstream_is_ready_in_health_only_mode() {
        let response = application(config::RuntimeConfig::default())
            .unwrap()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
