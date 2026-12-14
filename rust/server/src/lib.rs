#![forbid(unsafe_code)]

mod api_key_gate;
mod auth_http;
mod available_groups;
mod avatar;
pub mod cli;
mod common;
pub mod config;
mod email_verification;
mod gateway;
mod key_ip;
mod panel;
mod panel_rate_limit;
mod public_settings;
mod refresh;
mod totp_login;

use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;

struct AppState {
    config: config::RuntimeConfig,
    key_hashes: Vec<[u8; 32]>,
    transport: Option<gateway::Transport>,
    panel: Option<panel::Panel>,
    linuxdo_mock: Option<panel::linuxdo_exchange::MockExchange>,
}

pub fn application(mut config: config::RuntimeConfig) -> Result<Router, config::ConfigError> {
    config.validate()?;
    let transport = gateway::Transport::new(&mut config)?;
    let panel = match config.panel.as_ref() {
        Some(value) => Some(panel::Panel::open(value, &config.timezone)?),
        None => None,
    };
    let key_hashes = config
        .api_keys
        .drain(..)
        .map(|key| Sha256::digest(key.as_bytes()).into())
        .collect();
    let linuxdo_mock = panel::linuxdo_exchange::MockExchange::open(&config.linuxdo_connect)?;
    let state = Arc::new(AppState {
        linuxdo_mock,
        config,
        key_hashes,
        transport,
        panel,
    });
    let router = Router::new()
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
        .route("/setup/status", get(common::setup_status))
        .route(
            "/api/event_logging/batch",
            post(common::event_logging_batch),
        )
        .route("/v1/chat/completions", post(gateway::relay))
        .route("/api/v1/auth/me", get(panel::read_profile))
        .route("/api/v1/user/profile", get(panel::read_profile))
        .route("/api/v1/user", put(panel::update_profile))
        .route("/api/v1/user/password", put(panel::change_password))
        .route(
            "/api/v1/user/auth-identities/bind/start",
            post(panel::start_identity_binding),
        )
        .route(
            "/api/v1/user/account-bindings/email",
            // Axum prefers this static path over {provider}, even for DELETE.
            post(panel::bind_email).delete(panel::unbind_identity),
        )
        .route(
            "/api/v1/user/account-bindings/{provider}",
            axum::routing::delete(panel::unbind_identity),
        )
        .route(
            "/api/v1/user/account-bindings/email/send-code",
            post(panel::send_email_binding_code),
        )
        .route(
            "/api/v1/user/platform-quotas",
            get(panel::read_platform_quotas),
        )
        .route("/api/v1/user/totp/status", get(panel::read_totp_status))
        .route(
            "/api/v1/user/totp/verification-method",
            get(panel::read_totp_verification_method),
        )
        .route("/api/v1/user/totp/send-code", post(panel::send_totp_code))
        .route("/api/v1/user/totp/setup", post(panel::start_totp_setup))
        .route("/api/v1/user/totp/enable", post(panel::enable_totp))
        .route("/api/v1/user/totp/disable", post(panel::disable_totp))
        .route("/api/v1/user/totp/step-up", post(panel::step_up))
        .route(
            "/api/v1/admin/settings/admin-api-key",
            axum::routing::delete(panel::revoke_legacy_admin_key),
        )
        .route("/api/v1/usage", get(panel::read_usage_list))
        .route(
            "/api/v1/user/api-keys/{id}/usage/daily",
            get(panel::read_daily_key_usage),
        )
        .route("/api/v1/usage/stats", get(panel::read_usage_stats))
        .route(
            "/api/v1/usage/dashboard/stats",
            get(panel::read_usage_overview),
        )
        .route(
            "/api/v1/usage/dashboard/trend",
            get(panel::read_usage_trend),
        )
        .route(
            "/api/v1/usage/dashboard/models",
            get(panel::read_usage_models),
        )
        .route(
            "/api/v1/usage/dashboard/snapshot-v2",
            get(panel::read_usage_snapshot),
        )
        .route(
            "/api/v1/usage/dashboard/api-keys-usage",
            post(panel::read_batch_key_costs),
        )
        .route("/api/v1/usage/errors", get(panel::read_usage_errors))
        .route(
            "/api/v1/usage/errors/{id}",
            get(panel::read_usage_error_detail),
        )
        .route("/api/v1/usage/{id}", get(panel::read_usage_detail))
        .route(
            "/api/v1/groups/available",
            get(panel::read_available_groups),
        )
        .route("/api/v1/groups/rates", get(panel::read_group_rates))
        .route(
            "/api/v1/keys",
            get(panel::read_key_list).post(panel::create_key),
        )
        .route(
            "/api/v1/keys/{id}",
            get(panel::read_key_detail)
                .put(panel::update_key)
                .delete(panel::delete_key),
        )
        .route("/api/v1/auth/login", post(auth_http::login))
        .route("/api/v1/auth/login/2fa", post(auth_http::login_totp))
        .route("/api/v1/auth/refresh", post(auth_http::refresh))
        .route("/api/v1/auth/logout", post(auth_http::logout))
        .route(
            "/api/v1/auth/oauth/pending/exchange",
            post(auth_http::pending_exchange::exchange),
        )
        .route(
            "/api/v1/auth/oauth/pending/send-verify-code",
            post(auth_http::pending_verify::send),
        )
        .route(
            "/api/v1/auth/oauth/linuxdo/bind-login",
            post(auth_http::pending_bind_login::linuxdo_bind_login),
        )
        .route(
            "/api/v1/auth/oauth/linuxdo/create-account",
            post(auth_http::pending_verify::linuxdo_create_account),
        )
        .route(
            "/api/v1/auth/oauth/wechat/bind-login",
            post(auth_http::pending_bind_login::wechat_bind_login),
        )
        .route(
            "/api/v1/auth/oauth/wechat/create-account",
            post(auth_http::pending_verify::wechat_create_account),
        )
        .route(
            "/api/v1/auth/oauth/oidc/bind-login",
            post(auth_http::pending_bind_login::oidc_bind_login),
        )
        .route(
            "/api/v1/auth/oauth/oidc/create-account",
            post(auth_http::pending_verify::oidc_create_account),
        )
        .route(
            "/api/v1/auth/oauth/dingtalk/bind-login",
            post(auth_http::pending_bind_login::dingtalk_bind_login),
        )
        .route(
            "/api/v1/auth/oauth/dingtalk/create-account",
            post(auth_http::pending_verify::dingtalk_create_account),
        )
        .route(
            "/api/v1/auth/oauth/pending/bind-login",
            post(auth_http::pending_bind_login::bind_login),
        )
        .route(
            "/api/v1/auth/oauth/pending/create-account",
            post(auth_http::pending_verify::create_account),
        )
        .route(
            "/api/v1/auth/oauth/linuxdo/start",
            get(panel::linuxdo_start::login).post(panel::linuxdo_start::login),
        )
        .route(
            "/api/v1/auth/oauth/linuxdo/bind/start",
            get(panel::linuxdo_start::bind),
        )
        .route(
            "/api/v1/auth/oauth/linuxdo/callback",
            get(panel::linuxdo_start::callback),
        )
        .route(
            "/api/v1/auth/oauth/bind-token",
            post(panel::bind_cookie::issue),
        )
        .route(
            "/api/v1/auth/revoke-all-sessions",
            post(panel::revoke_all_sessions),
        )
        .route("/api/v1/auth/register", post(auth_http::register))
        .route(
            "/api/v1/auth/send-verify-code",
            post(auth_http::send_verification_code),
        )
        .route(
            "/api/v1/auth/validate-promo-code",
            post(auth_http::validate_promo_code),
        )
        .route(
            "/api/v1/auth/validate-invitation-code",
            post(auth_http::validate_invitation_code),
        )
        .route("/api/v1/settings/public", get(public_settings::read_public));
    let router = panel::self_announcements::routes(router);
    let router = panel::self_monitors::routes(router);
    let router = panel::self_notice::routes(router);
    let router = panel::self_passkeys::routes(router);
    let router = auth_http::ceremony::routes(router);
    let router = auth_http::pending_complete::routes(router);
    let router = panel::self_subscriptions::routes(router);
    let router = panel::self_affiliate::routes(router);
    let router = panel::self_redeem::routes(router);
    let router = panel::self_recovery::routes(router);
    let router = panel::self_channels::routes(router);
    let router = panel::self_mcp::routes(router);
    let router = panel::self_external::routes(router);
    Ok(router.with_state(state))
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

#[cfg(test)]
mod send_diagnostics {
    use super::*;
    fn assert_send<T: Send>(_: &T) {}
    fn assert_sync<T: Sync>() {}
    #[test]
    fn panel_state_and_handler_future_are_send() {
        assert_sync::<AppState>();
        let state = Arc::new(AppState {
            config: config::RuntimeConfig::default(),
            key_hashes: Vec::new(),
            transport: None,
            linuxdo_mock: None,
            panel: None,
        });
        let request = axum::extract::Request::new(axum::body::Body::empty());
        let future = panel::read_profile(axum::extract::State(state), request);
        assert_send(&future);
    }
}

#[cfg(test)]
mod gateway_tests;

pub mod profile;
