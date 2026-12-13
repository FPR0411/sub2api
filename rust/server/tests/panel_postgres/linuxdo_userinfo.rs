//! The second request has its own opt-in and stays on the synthetic origin.
#[test]
fn userinfo_requires_an_explicit_local_token_mock() {
    let mut cfg = serde_json::json!({"linuxdo_connect":{"local_userinfo_mock":true,"authorize_url":"http://127.0.0.1:4312/authorize"}});
    let valid =
        |v: &serde_json::Value| crate::RuntimeConfig::from_json(v.to_string().as_bytes()).is_ok();
    assert!(!valid(&cfg));
    cfg["linuxdo_connect"]["local_token_mock"] = "client_secret_basic".into();
    assert!(
        valid(&cfg),
        "local userinfo cannot be enabled after mock token exchange"
    );
    cfg["linuxdo_connect"]["userinfo_url"] = "http://127.0.0.1:4444/other".into();
    assert!(!valid(&cfg));
}

use super::*;
#[path = "linuxdo_pending.rs"]
mod issuance;
use tokio::time::{Duration, timeout};
const ERROR: &str = "userinfo_failed&error_message=failed+to+fetch+user+info";

pub(super) fn endpoint(
    log: Arc<Mutex<Vec<Seen>>>,
    entered: Arc<Semaphore>,
) -> axum::routing::MethodRouter {
    axum::routing::get(
        move |uri: axum::http::Uri, headers: HeaderMap, body: Bytes| {
            let token = headers
                .get("authorization")
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            log.lock().unwrap().push(Seen {
                headers,
                form: form_urlencoded::parse(&body).into_owned().collect(),
                path: uri.to_string(),
            });
            entered.add_permits(1);
            async move {
                match token
                    .strip_prefix("Bearer mock-profile-")
                    .unwrap_or_default()
                {
                    mode if mode.starts_with("compat-") => axum::Json(serde_json::json!({
                        "sub":"A-1_x", "name":"Local",
                        "email":format!("  {}@EXAMPLE.INVALID  ",mode[7..].to_ascii_uppercase())
                    })).into_response(),
                    "avatar" => axum::Json(serde_json::json!({
                        "sub":"A-1_x", "username":"fixture_handle", "name":"  Local  ",
                        "avatar_url":"  https://linux.do/user_avatar/linux.do/fixture/90/123.png  "
                    })).into_response(),
                    "cdn" => axum::Json(serde_json::json!({
                        "sub":"A-1_x", "name":"Local", "avatar":"https://cdn.linux.do/user_avatar/fixture/90/456.png"
                    })).into_response(),
                    "untrusted" => axum::Json(serde_json::json!({
                        "sub":"A-1_x", "name":"Local", "picture":"https://elsewhere.invalid/user_avatar/avatar.png"
                    })).into_response(),
                    "unicode" => axum::Json(serde_json::json!({
                        "sub":"A-1_x", "username":"provider_handle",
                        "name": format!(" \u{3000}{}e\u{301}\u{1f680}tail\u{3000} ","\u{661f}".repeat(98)),
                        "avatar_url":"https://linux.do/user_avatar/linux.do/fixture/90/123.png"
                    })).into_response(),
                    "control"=> axum::Json(serde_json::json!({"sub":"A-1_x","name":"invalid\nname"})).into_response(),
                    "nested" => {
                        r#"{"user":{"id":123,"name":"Local","email":"existing@example.invalid"}}"#
                            .into_response()
                    }
                    "root" => r#"{"sub":"A-1_x","id":false,"email":"existing@example.invalid"}"#
                        .into_response(),
                    "max" => axum::Json(serde_json::json!({"uid":"A".repeat(56)})).into_response(),
                    "empty" => "{}".into_response(),
                    "priority" => r#"{"sub":"../unsafe","id":"safe"}"#.into_response(),
                    "long" => axum::Json(serde_json::json!({"id":"x".repeat(57)})).into_response(),
                    "type" => r#"{"id":true}"#.into_response(),
                    "double" => r#"{"id":123,"id":456}"#.into_response(),
                    "negative" => r#"{"id":-1}"#.into_response(),
                    "status" => {
                        (StatusCode::BAD_GATEWAY, "private upstream failure").into_response()
                    }
                    "redirect" => {
                        (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, "/trap")]).into_response()
                    }
                    "large" => format!("{}{}", r#"{"id":1}"#, " ".repeat(65536)).into_response(),
                    "stream" => {
                        let chunks = futures_util::stream::iter([
                            Ok::<_, std::io::Error>(Bytes::from_static(br#"{"id":1}"#)),
                            Ok(Bytes::from(vec![b' '; 65536])),
                        ]);
                        Response::new(Body::from_stream(chunks))
                    }
                    "stall" => std::future::pending::<Response>().await,
                    _ => (StatusCode::UNAUTHORIZED, "unexpected credential").into_response(),
                }
            }
        },
    )
}
async fn setup(mock: &Mock) -> (Binding, Jar, String) {
    let mut config =
        settings(&format!("{}/authorize", mock.origin), "client_secret_basic").unwrap();
    config.panel = crate::panel_config().panel;
    config.linuxdo_connect.use_pkce = true;
    config.linuxdo_connect.local_userinfo_mock = true;
    let mut b = configured().await;
    b.set(CLIENT, ID).await;
    b.set(SECRET_KEY, SECRET).await;
    b.app = crate::application(config).unwrap();
    context(b).await
}
fn pending(reply: &Reply) {
    rejected(
        reply,
        501,
        Some("LINUXDO_PENDING_UNSUPPORTED"),
        "LinuxDo pending sessions are not yet supported",
    );
    cleanup(reply, false);
    let body = String::from_utf8_lossy(&reply.body);
    assert!(!body.contains("@") && !body.contains("mock-profile-") && !body.contains("A-1_x"));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn userinfo_get_only_receives_the_mock_bearer_and_does_not_persist() {
    let mock = Mock::new().await;
    let (b, jar, query) = setup(&mock).await;
    let before = snapshot(&b).await;
    let mut replies = Vec::new();
    for key in ["root", "nested", "max"] {
        let code = format!("mock-profile-{key}");
        replies.push((
            key,
            callback(&b, &query.replace("mock-exchange-only", &code), &jar, false).await,
        ));
    }
    let after = snapshot(&b).await;
    b.finish().await;
    let seen = mock.log.lock().unwrap();
    assert_eq!(seen.len(), 6);
    assert_eq!(before, after);
    let (pairs, remainder) = seen.as_chunks::<2>();
    assert!(remainder.is_empty());
    assert_eq!(pairs.len(), replies.len());
    for ((key, result), [token, get]) in replies.into_iter().zip(pairs) {
        pending(&result);
        assert_eq!(token.path, "/oauth2/token");
        assert_eq!(get.path, "/api/user");
        assert!(get.headers["authorization"] == format!("Bearer mock-profile-{key}"));
        assert_eq!(get.headers.get_all("authorization").iter().count(), 1);
        assert!(get.headers["accept"] == "application/json" && get.form.is_empty());
        for name in [
            "cookie",
            "x-forwarded-proto",
            "proxy-authorization",
            "referer",
        ] {
            assert!(!get.headers.contains_key(name));
        }
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn bad_profiles_stay_private_and_no_redirect_is_followed() {
    let mock = Mock::new().await;
    let (b, jar, query) = setup(&mock).await;
    let mut replies = Vec::new();
    for key in [
        "empty", "priority", "long", "type", "double", "negative", "status", "redirect", "large",
        "stream",
    ] {
        replies.push(
            callback(
                &b,
                &query.replace("exchange-only", &format!("profile-{key}")),
                &jar,
                false,
            )
            .await,
        );
    }
    let failed_token = callback(&b, &query.replace("exchange-only", "error"), &jar, false).await;
    b.finish().await;
    for reply in replies {
        fragment(&reply, ERROR);
        cleanup(&reply, false);
    }
    fragment(&failed_token, FAILED);
    let log = mock.log.lock().unwrap();
    assert_eq!(log.len(), 21);
    assert!(
        log.iter()
            .all(|r| matches!(r.path.as_str(), "/oauth2/token" | "/api/user"))
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn userinfo_timeout_is_bounded_and_allows_a_later_request() {
    let mock = Mock::new().await;
    let (b, jar, query) = setup(&mock).await;
    let q = query.replace("exchange-only", "profile-stall");
    let stalled = timeout(Duration::from_secs(5), callback(&b, &q, &jar, false)).await;
    let retry = callback(
        &b,
        &query.replace("exchange-only", "profile-nested"),
        &jar,
        false,
    )
    .await;
    b.finish().await;
    fragment(&stalled.expect("userinfo deadline"), ERROR);
    pending(&retry);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn slow_profiles_hold_both_exchange_slots_until_cancellation() {
    let mock = Mock::new().await;
    let (b, jar, query) = setup(&mock).await;
    let stall = query.replace("exchange-only", "profile-stall");
    let normal = query.replace("exchange-only", "profile-root");
    let denied = {
        let held = async {
            tokio::join!(
                callback(&b, &stall, &jar, false),
                callback(&b, &stall, &jar, false)
            )
        };
        let check = async {
            mock.entered.acquire_many(4).await.unwrap().forget();
            callback(&b, &normal, &jar, false).await
        };
        tokio::select! {res=check=>Some(res),_=held=>None,_=tokio::time::sleep(Duration::from_secs(5))=>None}
    };
    let (one, two) = tokio::join!(
        callback(&b, &normal, &jar, false),
        callback(&b, &normal, &jar, false)
    );
    b.finish().await;
    let rejected_reply = denied.expect("two blocked userinfo calls must reach the listener");
    rejected(
        &rejected_reply,
        503,
        Some("SERVICE_UNAVAILABLE"),
        "service temporarily unavailable",
    );
    cleanup(&rejected_reply, false);
    pending(&one);
    pending(&two);
    assert_eq!(mock.log.lock().unwrap().len(), 8);
}
