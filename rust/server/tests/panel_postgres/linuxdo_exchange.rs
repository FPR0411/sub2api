//! Synthetic, same-origin loopback exchange. All endpoints are local.
fn settings(
    authorize: &str,
    mode: &str,
) -> Result<crate::RuntimeConfig, sub2api_server::config::ConfigError> {
    let raw =
        serde_json::json!({"linuxdo_connect":{"authorize_url":authorize,"local_token_mock":mode}});
    crate::RuntimeConfig::from_json(raw.to_string().as_bytes())
}
#[test]
fn mock_requires_explicit_method_and_private_http_origin() {
    for mode in ["client_secret_post", "client_secret_basic", "none"] {
        for url in [
            "http://127.0.0.1:55001/authorize",
            "http://[::1]:55002/oauth2/authorize",
        ] {
            assert!(
                settings(url, mode).is_ok(),
                "synthetic loopback configuration rejected"
            );
        }
    }
    for url in [
        "https://connect.linux.do/oauth2/authorize",
        "http://localhost:4311/authorize",
        "https://127.0.0.1:4311/authorize",
        "http://127.0.0.1/authorize",
        "http://127.0.0.1:90/authorize",
        "http://192.0.2.1:9999/authorize",
        "http://user@127.0.0.1:4444/authorize",
        "http://127.0.0.1:4444/authorize?tenant=x",
        "http://127.0.0.1:4444/arbitrary",
    ] {
        assert!(
            settings(url, "client_secret_post").is_err(),
            "unsafe mock configuration accepted"
        );
    }
    assert!(settings("http://127.0.0.1:4311/authorize", "unspecified").is_err());
}

use super::*;
#[path = "linuxdo_userinfo.rs"]
mod userinfo;
use axum::{
    Router,
    body::Bytes,
    response::{IntoResponse, Response},
    routing::post,
};
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
const ID: &str = "sub2api-linuxdo-mock";
const SECRET: &str = "sub2api-linuxdo-mock-secret";
const FAILED: &str = "token_exchange_failed&error_message=failed+to+exchange+oauth+code";
struct Seen {
    headers: HeaderMap,
    form: BTreeMap<String, String>,
    path: String,
}
async fn response_for(code: &str) -> Response {
    match code {
        item if item.starts_with("mock-profile-") => format!("access_token={item}").into_response(),
        "mock-form" => {
            "access_token=fixture%2Bonly&refresh_token=unused&token_type=bEaReR".into_response()
        }
        "mock-redirect" => (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, "/trap")]).into_response(),
        "mock-error" => (
            StatusCode::BAD_REQUEST,
            "private provider detail: fixture-only",
        )
            .into_response(),
        "mock-type" => r#"{"access_token":"fixture-only","token_type":"Basic"}"#.into_response(),
        "mock-invalid" => r#"{"access_token":"bad token"}"#.into_response(),
        "mock-duplicate" => "access_token=one&access_token=two".into_response(),
        "mock-bad-form" => "access_token=fixture%zz".into_response(),
        "mock-ambiguous" => r#"{"access_token":"one","error":"invalid_request"}"#.into_response(),
        "mock-empty" => "{}".into_response(),
        "mock-large" => format!(
            "{}{}",
            r#"{"access_token":"fixture-only"}"#,
            " ".repeat(65536)
        )
        .into_response(),
        "mock-stream" => {
            let chunks = futures_util::stream::iter([
                Ok::<_, std::io::Error>(Bytes::from_static(b"access_token=valid")),
                Ok(Bytes::from(vec![b' '; 65536])),
            ]);
            Response::new(Body::from_stream(chunks))
        }
        "mock-stall" => std::future::pending::<Response>().await,
        "mock-partial" => {
            use futures_util::StreamExt;
            let chunks = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(
                b"access_token=partial",
            ))]);
            Response::new(Body::from_stream(
                chunks.chain(futures_util::stream::pending()),
            ))
        }
        "mock-exact" => {
            let first = format!("access_token={}", "a".repeat(8192));
            format!("{first}{}", " ".repeat(65536 - first.len())).into_response()
        }
        "mock-over" => format!("access_token={}", "a".repeat(8193)).into_response(),
        "mock-json-duplicate" => r#"{"access_token":"one","access_token":"two"}"#.into_response(),
        _ => r#"{"access_token":"fixture-only","refresh_token":"ignore-me","expires_in":300}"#
            .into_response(),
    }
}
struct Mock {
    origin: String,
    log: Arc<Mutex<Vec<Seen>>>,
    entered: Arc<Semaphore>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Mock {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let records = log.clone();
        let entered = Arc::new(Semaphore::new(0));
        let signal = entered.clone();
        let handler = move |uri: axum::http::Uri, headers: HeaderMap, body: Bytes| {
            let log = records.clone();
            let entered = signal.clone();
            async move {
                let form: BTreeMap<_, _> = form_urlencoded::parse(&body).into_owned().collect();
                let code = form.get("code").cloned().unwrap_or_default();
                log.lock().unwrap().push(Seen {
                    headers,
                    form,
                    path: uri.to_string(),
                });
                entered.add_permits(1);
                response_for(&code).await
            }
        };
        let profile = userinfo::endpoint(log.clone(), entered.clone());
        let app = Router::new()
            .route("/api/user", profile)
            .route("/oauth2/token", post(handler.clone()))
            .fallback(handler);
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            origin,
            log,
            entered,
            task,
        }
    }
    async fn start(&self, mode: &str, pkce: bool) -> (Binding, Jar, String) {
        let mut config = settings(&format!("{}/authorize", self.origin), mode).unwrap();
        config.panel = crate::panel_config().panel;
        config.linuxdo_connect.use_pkce = pkce;
        let mut b = configured().await;
        b.set(CLIENT, ID).await;
        b.set(SECRET_KEY, SECRET).await;
        b.app = crate::application(config).unwrap();
        context(b).await
    }
}
fn stop_at_userinfo(reply: &Reply) {
    rejected(
        reply,
        501,
        Some("LINUXDO_USERINFO_UNSUPPORTED"),
        "LinuxDo user information is not yet supported",
    );
    cleanup(reply, false);
    let body = String::from_utf8_lossy(&reply.body);
    assert!(!body.contains("fixture") && !body.contains("ignore-me"));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn local_exchange_uses_go_form_and_only_explicit_client_auth() {
    let mut cases = Vec::new();
    for (mode, pkce) in [
        ("client_secret_post", true),
        ("client_secret_basic", false),
        ("none", true),
    ] {
        let mock = Mock::new().await;
        let (b, jar, query) = mock.start(mode, pkce).await;
        let before = snapshot(&b).await;
        let one = callback(
            &b,
            &query.replace("mock-exchange-only", "mock-a%2Bb%26c"),
            &jar,
            false,
        )
        .await;
        let two = callback(
            &b,
            &query.replace("mock-exchange-only", "mock-form"),
            &jar,
            false,
        )
        .await;
        let after = snapshot(&b).await;
        b.finish().await;
        cases.push((mode, pkce, mock, jar, before, after, one, two));
    }
    for (mode, pkce, mock, jar, before, after, one, two) in cases {
        assert_eq!(before, after);
        let records = mock.log.lock().unwrap();
        assert_eq!(records.len(), 2);
        stop_at_userinfo(&one);
        stop_at_userinfo(&two);
        for (index, r) in records.iter().enumerate() {
            assert_eq!(r.path, "/oauth2/token");
            assert!(
                r.headers["accept"] == "application/json"
                    && r.headers["content-type"] == "application/x-www-form-urlencoded"
            );
            assert!(
                !r.headers.contains_key("cookie") && !r.headers.contains_key("x-forwarded-proto")
            );
            assert!(
                r.form["grant_type"] == "authorization_code"
                    && r.form["redirect_uri"] == CALLBACK
                    && r.form["client_id"] == ID
            );
            assert!(r.form["code"] == ["mock-a+b&c", "mock-form"][index]);
            assert_eq!(
                r.form.len(),
                4 + usize::from(pkce) + usize::from(mode == "client_secret_post")
            );
            if pkce {
                assert!(r.form["code_verifier"] == jar[VERIFIER]);
            }
            if mode == "client_secret_post" {
                assert!(r.form["client_secret"] == SECRET);
            } else {
                assert!(!r.form.contains_key("client_secret"));
            }
            if mode == "client_secret_basic" {
                let basic =
                    base64::engine::general_purpose::STANDARD.encode(format!("{ID}:{SECRET}"));
                assert!(r.headers["authorization"] == format!("Basic {basic}"));
            } else {
                assert!(!r.headers.contains_key("authorization"));
            }
        }
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn no_redirect_following_or_provider_body_on_failures() {
    let mock = Mock::new().await;
    let (b, jar, query) = mock.start("client_secret_post", true).await;
    let mut replies = Vec::new();
    for suffix in [
        "redirect",
        "error",
        "type",
        "invalid",
        "duplicate",
        "bad-form",
        "ambiguous",
        "empty",
        "large",
        "stream",
    ] {
        replies.push(callback(&b, &query.replace("exchange-only", suffix), &jar, false).await);
    }
    b.finish().await;
    let log = mock.log.lock().unwrap();
    assert_eq!(log.len(), replies.len());
    assert!(log.iter().all(|v| v.path == "/oauth2/token"));
    for reply in replies {
        fragment(&reply, FAILED);
        cleanup(&reply, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn never_send_real_settings_or_unvalidated_callback_data() {
    let mock = Mock::new().await;
    let (b, mut jar, query) = mock.start("client_secret_post", true).await;
    let code = callback(
        &b,
        &query.replace("mock-exchange-only", "other-source"),
        &jar,
        false,
    )
    .await;
    let old = jar.remove(TARGET).unwrap();
    let invalid = callback(&b, &query, &jar, false).await;
    jar.insert(TARGET.into(), old);
    let mut rejected_cases = Vec::new();
    for (field, other, normal) in [
        (CLIENT, "other-client", ID),
        (SECRET_KEY, FIXTURE_SECRET, SECRET),
        (REDIRECT, "https://example.invalid/callback", CALLBACK),
    ] {
        b.set(field, other).await;
        rejected_cases.push(callback(&b, &query, &jar, false).await);
        rejected_cases.push(request(&b, "", Some(&b.token), false).await);
        b.set(field, normal).await;
    }
    b.finish().await;
    assert!(mock.log.lock().unwrap().is_empty());
    fragment(&invalid, INVALID_BIND);
    fragment(&code, FAILED);
    for reply in rejected_cases {
        rejected(
            &reply,
            500,
            Some("OAUTH_CONFIG_INVALID"),
            "oauth local mock requires synthetic settings",
        );
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn deadline_bounds_a_stalled_token_response() {
    let mock = Mock::new().await;
    let (b, jar, query) = mock.start("client_secret_post", false).await;
    let stalled = query.replace("exchange-only", "stall");
    let first = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        callback(&b, &stalled, &jar, false),
    )
    .await;
    let next = callback(&b, &query, &jar, false).await;
    b.finish().await;
    fragment(&first.expect("exchange exceeded outer limit"), FAILED);
    stop_at_userinfo(&next);
    assert_eq!(mock.log.lock().unwrap().len(), 2);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn two_stalled_requests_deny_more_work_and_cancellation_releases_both_slots() {
    let mock = Mock::new().await;
    let (b, jar, query) = mock.start("client_secret_post", true).await;
    let stalled = query.replace("exchange-only", "stall");
    let busy = {
        let held = async {
            tokio::join!(
                callback(&b, &stalled, &jar, false),
                callback(&b, &stalled, &jar, false)
            )
        };
        let observer = async {
            mock.entered.acquire_many(2).await.unwrap().forget();
            callback(&b, &query, &jar, false).await
        };
        tokio::select! {result=observer=>Some(result),_=held=>None,_=tokio::time::sleep(std::time::Duration::from_secs(5))=>None}
    };
    let (one, two) = tokio::join!(
        callback(&b, &query, &jar, false),
        callback(&b, &query, &jar, false)
    );
    b.finish().await;
    let denied = busy.expect("two exchange calls must be observable before completion");
    rejected(
        &denied,
        503,
        Some("SERVICE_UNAVAILABLE"),
        "service temporarily unavailable",
    );
    cleanup(&denied, false);
    stop_at_userinfo(&one);
    stop_at_userinfo(&two);
    assert_eq!(mock.log.lock().unwrap().len(), 4);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn no_mock_selected_means_no_outbound_request_even_on_loopback() {
    let mock = Mock::new().await;
    let mut config = crate::panel_config();
    config.linuxdo_connect.authorize_url = format!("{}/authorize", mock.origin);
    let mut b = configured().await;
    b.app = crate::application(config).unwrap();
    let (b, jar, query) = context(b).await;
    let response = callback(&b, &query, &jar, false).await;
    b.finish().await;
    rejected(
        &response,
        501,
        Some("LINUXDO_EXCHANGE_UNSUPPORTED"),
        "LinuxDo token exchange is not yet supported",
    );
    assert!(mock.log.lock().unwrap().is_empty());
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn exact_body_and_token_limits_and_partial_stream_timeout() {
    let mock = Mock::new().await;
    let (b, jar, query) = mock.start("none", false).await;
    b.set(SECRET_KEY, "").await;
    let mut errors = Vec::new();
    for suffix in ["over", "json-duplicate", "partial"] {
        let q = query.replace("exchange-only", suffix);
        errors.push(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                callback(&b, &q, &jar, false),
            )
            .await,
        );
    }
    let good = callback(&b, &query.replace("exchange-only", "exact"), &jar, false).await;
    b.finish().await;
    for error in errors {
        fragment(&error.expect("body deadline exceeded"), FAILED);
    }
    stop_at_userinfo(&good);
    assert_eq!(mock.log.lock().unwrap().len(), 4);
}
