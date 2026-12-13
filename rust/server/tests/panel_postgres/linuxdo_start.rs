//! No provider requests. Inspect the Axum response without following Location.
use super::{Binding, StatusCode, Value};
use axum::{
    body::Body,
    http::{
        HeaderMap, Request,
        header::{LOCATION, SET_COOKIE},
    },
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt;
use ring::hmac;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tower::ServiceExt;

#[path = "linuxdo_callback.rs"]
mod callback;
#[path = "linuxdo_login.rs"]
mod login;

const PATH: &str = "/api/v1/auth/oauth/linuxdo/bind/start";
const CALLBACK: &str = "http://127.0.0.1:4311/api/v1/auth/oauth/linuxdo/callback";
const ENABLED: &str = "linuxdo_connect_enabled";
const CLIENT: &str = "linuxdo_connect_client_id";
const SECRET_KEY: &str = "linuxdo_connect_client_secret";
const REDIRECT: &str = "linuxdo_connect_redirect_url";
const HANDOFF: &str = "oauth_bind_access_token";
const FIXTURE_SECRET: &str = "synthetic-provider-only-not-for-output";

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}
async fn request(b: &Binding, query: &str, token: Option<&str>, tls: bool) -> Reply {
    let mut req = Request::get(format!("{PATH}{query}"))
        .header("authorization", format!("Bearer {}", b.token));
    if let Some(token) = token {
        req = req.header("cookie", format!("theme=dark; {HANDOFF}={token}"));
    }
    if tls {
        req = req.header("x-forwarded-proto", "https");
    }
    let response = b
        .app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}
async fn configured() -> Binding {
    let b = Binding::new().await;
    b.set(ENABLED, "true").await;
    b.set(CLIENT, " client*~ 1 ").await;
    b.set(REDIRECT, CALLBACK).await;
    b.set(SECRET_KEY, FIXTURE_SECRET).await;
    b
}
fn rejected(reply: &Reply, status: u16, reason: Option<&str>, message: &str) {
    assert_eq!(reply.status.as_u16(), status);
    assert!(!reply.headers.contains_key(LOCATION));
    let value: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
    assert_eq!(value["code"], status);
    assert_eq!(value.get("reason").and_then(Value::as_str), reason);
    assert!(value["message"] == message);
    assert!(!String::from_utf8_lossy(&reply.body).contains(FIXTURE_SECRET));
}
fn cookies(reply: &Reply, tls: bool) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    for header in reply.headers.get_all(SET_COOKIE) {
        assert!(header.is_sensitive());
        let mut chunks = header.to_str().unwrap().split(';').map(str::trim);
        let (name, value) = chunks.next().unwrap().split_once('=').unwrap();
        let path = if name.starts_with("linuxdo_") {
            "Path=/api/v1/auth/oauth/linuxdo"
        } else {
            "Path=/api/v1/auth/oauth"
        };
        let mut expected = vec![
            path,
            "HttpOnly",
            "SameSite=Lax",
            if value.is_empty() {
                "Max-Age=0"
            } else {
                "Max-Age=600"
            },
        ];
        if tls {
            expected.push("Secure");
        }
        let mut actual: Vec<_> = chunks.collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert!(expected == actual, "cookie scope or lifetime mismatch");
        let decoded = String::from_utf8(B64.decode(value).unwrap()).unwrap();
        assert!(entries.insert(name.to_string(), decoded).is_none());
    }
    entries
}
fn redirect(
    reply: &Reply,
    id: i64,
    tls: bool,
    pkce: bool,
    path: &str,
    promo: &str,
) -> BTreeMap<String, String> {
    assert_eq!(reply.status, StatusCode::FOUND);
    let map = cookies(reply, tls);
    assert_eq!(map.len(), if pkce { 9 } else { 8 });
    for name in [HANDOFF, "oauth_pending_session"] {
        assert!(map[name].is_empty());
    }
    assert!(map["linuxdo_oauth_intent"] == "bind_current_user");
    assert!(map["linuxdo_oauth_redirect"] == path);
    assert!(map["oauth_promo_code"] == promo);
    let state = &map["linuxdo_oauth_state"];
    let browser = &map["oauth_pending_browser_session"];
    assert!(state != browser);
    for nonce in [state, browser] {
        assert_eq!(B64.decode(nonce).unwrap().len(), 32);
    }
    let (payload, mac) = map["linuxdo_oauth_bind_user"].split_once('.').unwrap();
    assert!(payload == id.to_string());
    let key = hmac::Key::new(hmac::HMAC_SHA256, crate::SECRET.as_bytes());
    assert!(hmac::verify(&key, payload.as_bytes(), &B64.decode(mac).unwrap()).is_ok());
    let location = reply.headers[LOCATION].to_str().unwrap();
    assert!(!location.contains(FIXTURE_SECRET));
    assert!(!String::from_utf8_lossy(&reply.body).contains(FIXTURE_SECRET));
    let url = reqwest::Url::parse(location).unwrap();
    let q: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(url.query_pairs().count(), q.len());
    assert!(
        q["state"] == *state
            && q["client_id"] == "client*~ 1"
            && q["redirect_uri"] == CALLBACK
            && q["response_type"] == "code"
    );
    if pkce {
        let verifier = &map["linuxdo_oauth_verifier"];
        assert_eq!(B64.decode(verifier).unwrap().len(), 32);
        assert!(verifier != state && verifier != browser && !location.contains(verifier));
        assert!(
            q["code_challenge"] == B64.encode(Sha256::digest(verifier.as_bytes()))
                && q["code_challenge_method"] == "S256"
        );
        assert!(location.starts_with("http://127.0.0.1:4321/authorize?"));
        assert!(q["tenant"] == "fixture" && q["scope"] == "user profile");
        assert_eq!(q.len(), 8);
    } else {
        let expected = format!(
            "https://connect.linux.do/oauth2/authorize?client_id=client%2A~+1&redirect_uri=http%3A%2F%2F127.0.0.1%3A4311%2Fapi%2Fv1%2Fauth%2Foauth%2Flinuxdo%2Fcallback&response_type=code&scope=user&state={state}"
        );
        assert!(
            location == expected,
            "default query differs from Go url.Values.Encode"
        );
    }
    map
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn settings_and_backend_mode_precede_the_handoff() {
    let b = Binding::new().await;
    b.set("backend_mode_enabled", "true").await;
    let backend = request(&b, "", None, false).await;
    b.set("backend_mode_enabled", "false").await;
    let disabled = request(&b, "", None, false).await;
    b.set(ENABLED, "true").await;
    let absent = request(&b, "", None, false).await;
    b.set(CLIENT, "fixture").await;
    let missing = request(&b, "", None, false).await;
    b.set(REDIRECT, "//bad.invalid/cb").await;
    let invalid = request(&b, "", None, false).await;
    b.set(REDIRECT, CALLBACK).await;
    let secret = request(&b, "", None, false).await;
    b.finish().await;
    rejected(
        &backend,
        403,
        None,
        "Backend mode is active. Registration and self-service auth flows are disabled.",
    );
    rejected(
        &disabled,
        404,
        Some("OAUTH_DISABLED"),
        "oauth login is disabled",
    );
    for (result, what) in [
        (absent, "client id not configured"),
        (missing, "redirect url not configured"),
        (invalid, "redirect url invalid"),
        (secret, "client secret not configured"),
    ] {
        rejected(
            &result,
            500,
            Some("OAUTH_CONFIG_INVALID"),
            &format!("oauth {what}"),
        );
        assert!(!result.headers.contains_key(SET_COOKIE));
    }
    assert!(
        !backend.headers.contains_key(SET_COOKIE) && !disabled.headers.contains_key(SET_COOKIE)
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn bind_get_requires_current_handoff_not_a_header_or_query_token() {
    let b = configured().await;
    let missing = request(&b, "?intent=login&access_token=untrusted", None, false).await;
    let invalid = request(&b, "", Some("invalid"), false).await;
    b.f.db
        .execute(
            "UPDATE public.users SET status='disabled' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let inactive = request(&b, "", Some(&b.token), false).await;
    b.f.db
        .execute(
            "UPDATE public.users SET status='active',password_hash='rotated-fixture' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let stale = request(&b, "", Some(&b.token), false).await;
    b.finish().await;
    for reply in [missing, invalid, inactive, stale] {
        rejected(&reply, 401, Some("UNAUTHORIZED"), "authentication required");
        let cleared = cookies(&reply, false);
        assert_eq!(cleared.len(), 1);
        assert!(cleared[HANDOFF].is_empty());
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn binding_redirect_is_forced_and_preserves_only_safe_local_return_state() {
    let b = configured().await;
    let id = b.id;
    let before=b.f.db.query_one("SELECT xmin::text,(SELECT count(*) FROM public.pending_auth_sessions WHERE target_user_id=$1) FROM public.users WHERE id=$1",&[&id]).await.unwrap();
    let first=request(&b,"?intent=login&redirect=%2Fprofile%3Fa%3D1%26b%3D2%23part&redirect=%2Fother&promo_code=+test+&client_id=other&user_id=-1",Some(&b.token),true).await;
    let mut fallbacks = Vec::new();
    for value in [
        "",
        "//elsewhere.invalid",
        "/%5Celsewhere.invalid",
        "/jump?url=https://other.invalid",
        "/x%0Ay",
        &format!("/{}", "a".repeat(2048)),
    ] {
        fallbacks.push(request(&b, &format!("?redirect={value}"), Some(&b.token), false).await);
    }
    let after=b.f.db.query_one("SELECT xmin::text,(SELECT count(*) FROM public.pending_auth_sessions WHERE target_user_id=$1) FROM public.users WHERE id=$1",&[&id]).await.unwrap();
    b.finish().await;
    let initial = redirect(&first, id, true, false, "/profile?a=1&b=2#part", "test");
    for next in fallbacks {
        let other = redirect(&next, id, false, false, "/dashboard", "");
        for key in ["linuxdo_oauth_state", "oauth_pending_browser_session"] {
            assert!(initial[key] != other[key]);
        }
    }
    assert_eq!(before.get::<_, &str>(0), after.get::<_, &str>(0));
    assert_eq!(before.get::<_, i64>(1), after.get::<_, i64>(1));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn loopback_authorize_override_preserves_fixed_query_and_uses_fresh_s256() {
    let config=crate::RuntimeConfig::from_json(br#"{"linuxdo_connect":{"authorize_url":"http://127.0.0.1:4321/authorize?state=old&tenant=fixture&client_id=x&client_id=y","scopes":"user profile","use_pkce":true}}"#);
    assert!(
        config.is_ok(),
        "loopback LinuxDo settings should be supported"
    );
    let mut config = config.unwrap();
    config.panel = crate::panel_config().panel;
    let mut b = configured().await;
    let id = b.id;
    b.app = crate::application(config).unwrap();
    let one = request(&b, "?redirect=/profile", Some(&b.token), true).await;
    let two = request(&b, "?redirect=/profile", Some(&b.token), true).await;
    b.finish().await;
    let first = redirect(&one, id, true, true, "/profile", "");
    let second = redirect(&two, id, true, true, "/profile", "");
    assert!(first["linuxdo_oauth_verifier"] != second["linuxdo_oauth_verifier"]);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn real_cookie_to_linuxdo_does_not_follow_an_unrelated_authorization_header() {
    let mut b = Binding::writer(false).await;
    b.set(ENABLED, "true").await;
    b.set(CLIENT, "client*~ 1").await;
    b.set(REDIRECT, CALLBACK).await;
    b.set(SECRET_KEY, FIXTURE_SECRET).await;
    let login = b.password_login().await;
    let access = login.1["data"]["access_token"].as_str().unwrap_or_default();
    let issued = b
        .app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/oauth/bind-token")
                .header("authorization", format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pair = issued
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .and_then(|v| v.strip_prefix("oauth_bind_access_token="))
        .unwrap_or_default();
    let id = b.id;
    let (other, email, version) = b.f.user("user").await;
    b.token = crate::signed_token(other, &email, "user", version);
    let result = request(&b, "?redirect=/profile", Some(pair), false).await;
    let refresh = b.refresh_after(&login.1).await;
    b.finish().await;
    assert_eq!(login.0, StatusCode::OK);
    assert_eq!(issued.status(), StatusCode::NO_CONTENT);
    assert!(pair == access && !pair.is_empty());
    let _ = redirect(&result, id, false, false, "/profile", "");
    assert_eq!(result.headers["cache-control"], "no-store");
    assert_eq!(result.headers["referrer-policy"], "no-referrer");
    assert_eq!(refresh.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn expired_or_oversize_handoffs_produce_no_authorization_context() {
    let b = configured().await;
    let secret = crate::JwtSecret::new(crate::SECRET.as_bytes());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = sub2api_auth::validate_jwt(&b.token, &secret, now).unwrap();
    claims.exp = Some(1);
    let expired = crate::sign_hs256(&claims, &secret).unwrap();
    let first = request(&b, "", Some(&expired), true).await;
    let second = request(&b, "", Some(&"a".repeat(8193)), true).await;
    let huge = request(
        &b,
        &format!("?promo_code={}", "x".repeat(2049)),
        Some(&b.token),
        true,
    )
    .await;
    let query = request(
        &b,
        &format!("?q={}", "z".repeat(16384)),
        Some(&b.token),
        true,
    )
    .await;
    b.finish().await;
    for result in [first, second] {
        rejected(
            &result,
            401,
            Some("UNAUTHORIZED"),
            "authentication required",
        );
        let map = cookies(&result, true);
        assert_eq!(map.len(), 1);
        assert!(map[HANDOFF].is_empty());
    }
    for result in [huge, query] {
        rejected(&result, 413, Some("REQUEST_TOO_LARGE"), "request too large");
        let map = cookies(&result, true);
        assert_eq!(map.len(), 1);
        assert!(map[HANDOFF].is_empty());
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unsafe_callback_and_non_loopback_authorize_overrides_cannot_redirect() {
    let b = configured().await;
    let mut results = Vec::new();
    for callback in [
        "http://example.invalid/cb",
        "https://name:pass@example.invalid/cb",
        "https://example.invalid/cb#secret",
        "http://127.0.0.1\\other/cb",
    ] {
        b.set(REDIRECT, callback).await;
        results.push(request(&b, "", Some(&b.token), false).await);
    }
    b.finish().await;
    for reply in results {
        rejected(
            &reply,
            500,
            Some("OAUTH_CONFIG_INVALID"),
            "oauth redirect url invalid",
        );
        assert!(!reply.headers.contains_key(SET_COOKIE));
    }
    for url in [
        "http://127.0.0.1@evil.invalid/",
        "http://localhost/",
        "https://untrusted.invalid/",
        "https://connect.linux.do/oauth2/authorize?client_secret=hidden",
        "http://127.0.0.1/#bad",
        "http://user@127.0.0.1/",
    ] {
        let raw = serde_json::json!({"linuxdo_connect":{"authorize_url":url}}).to_string();
        assert!(crate::RuntimeConfig::from_json(raw.as_bytes()).is_err());
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn head_does_not_mint_or_consume_browser_state() {
    let b = configured().await;
    let reply = b
        .app
        .clone()
        .oneshot(
            Request::head(PATH)
                .header("cookie", format!("{HANDOFF}={}", b.token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    b.finish().await;
    assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(!reply.headers().contains_key(LOCATION) && !reply.headers().contains_key(SET_COOKIE));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn handoff_query_unescape_uses_first_cookie_and_decodes_only_once() {
    let b = configured().await;
    let id = b.id;
    let quoted = format!("\"{}\"", b.token.replace('.', "%2E"));
    let first = request(&b, "", Some(&quoted), false).await;
    let duplicate = request(&b, "", Some(&format!("bad; {HANDOFF}={}", b.token)), false).await;
    let twice = request(&b, "", Some(&b.token.replace('.', "%252e")), false).await;
    let malformed = request(&b, "", Some(&format!("{}%", b.token)), false).await;
    let padded = request(
        &b,
        "",
        Some(&format!("{}{}", " ".repeat(8192), b.token)),
        false,
    )
    .await;
    b.finish().await;
    let _ = redirect(&first, id, false, false, "/dashboard", "");
    for reply in [duplicate, twice, malformed, padded] {
        rejected(&reply, 401, Some("UNAUTHORIZED"), "authentication required");
    }
}

#[test]
fn loopback_config_cannot_supply_credentials_or_fixed_pkce_in_location() {
    for field in [
        "client_secret",
        "access_token",
        "refresh_token",
        "code_verifier",
        "code_challenge",
        "code_challenge_method",
        "%63lient_secret",
    ] {
        let raw=serde_json::json!({"linuxdo_connect":{"authorize_url":format!("http://127.0.0.1:4331/authorize?{field}=fixture")}}).to_string();
        assert!(
            crate::RuntimeConfig::from_json(raw.as_bytes()).is_err(),
            "invalid field: {field}"
        );
    }
}
