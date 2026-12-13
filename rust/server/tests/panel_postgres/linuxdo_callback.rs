//! Drive the actual GET callback with cookies issued by the Rust binding GET.
//! Neither redirect is followed by an HTTP client.
use super::*;
#[path = "linuxdo_exchange.rs"]
mod exchange;

const API: &str = "/api/v1/auth/oauth/linuxdo/callback";
const STATE: &str = "linuxdo_oauth_state";
const BROWSER: &str = "oauth_pending_browser_session";
const TARGET: &str = "linuxdo_oauth_bind_user";
const INTENT: &str = "linuxdo_oauth_intent";
const VERIFIER: &str = "linuxdo_oauth_verifier";
const INVALID_STATE: &str = "invalid_state&error_message=invalid+oauth+state";
const INVALID_BIND: &str = "invalid_state&error_message=invalid+oauth+bind+target";
type Jar = BTreeMap<String, String>;
async fn started(pkce: bool) -> (Binding, Jar, String) {
    let mut b = configured().await;
    let mut config = crate::panel_config();
    config.linuxdo_connect.use_pkce = pkce;
    config.linuxdo_connect.authorize_url = "http://127.0.0.1:4321/authorize".into();
    b.app = crate::application(config).unwrap();
    context(b).await
}
async fn context(b: Binding) -> (Binding, Jar, String) {
    let start = request(
        &b,
        "?redirect=%2Fprofile&promo_code=fixture",
        Some(&b.token),
        false,
    )
    .await;
    let mut jar = cookies(&start, false);
    jar.retain(|_, v| !v.is_empty());
    let url = reqwest::Url::parse(start.headers[LOCATION].to_str().unwrap()).unwrap();
    let state = url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();
    let query = format!("code=mock-exchange-only&state={state}");
    (b, jar, query)
}
pub(super) async fn callback(b: &Binding, query: &str, jar: &Jar, tls: bool) -> Reply {
    let mut req = Request::get(format!("{API}?{query}"));
    for (name, value) in jar {
        req = req.header("cookie", format!("{name}=\"{}\"", B64.encode(value)));
    }
    if tls {
        req = req.header("x-forwarded-proto", "https");
    }
    let res = b
        .app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}
pub(super) fn cleanup(reply: &Reply, tls: bool) {
    let cleared = cookies(reply, tls);
    assert_eq!(cleared.len(), 6);
    for name in [
        STATE,
        VERIFIER,
        "linuxdo_oauth_redirect",
        INTENT,
        TARGET,
        "oauth_promo_code",
    ] {
        assert!(cleared[name].is_empty());
    }
    assert!(!cleared.contains_key(BROWSER));
}
fn fragment(reply: &Reply, expected: &str) {
    assert_eq!(reply.status, StatusCode::FOUND);
    let location = reply.headers[LOCATION].to_str().unwrap();
    assert!(
        location == format!("/auth/linuxdo/callback#error={expected}"),
        "unexpected error fragment"
    );
    assert!(
        reply.body.is_empty()
            && !location.contains(FIXTURE_SECRET)
            && !location.contains("mock-exchange-only")
    );
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert_eq!(reply.headers["pragma"], "no-cache");
    assert_eq!(reply.headers["referrer-policy"], "no-referrer");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn provider_refusal_and_missing_parameters_precede_cookie_cleanup() {
    let (b, jar, query) = started(false).await;
    let refusal=callback(&b,&format!("{query}&error=+access_denied+&error_description=+sorry+%26+retry%3F+&redirect=//bad.invalid"),&jar,false).await;
    let missing = callback(
        &b,
        "code=mock-exchange-only&state=+&state=second",
        &jar,
        false,
    )
    .await;
    let missing_code = callback(&b, "state=abc", &jar, false).await;
    b.finish().await;
    fragment(
        &refusal,
        "provider_error&error_description=sorry+%2526+retry%253F&error_message=access_denied",
    );
    for reply in [&missing, &missing_code] {
        fragment(reply, "missing_params&error_message=missing+code%252Fstate");
    }
    for reply in [refusal, missing, missing_code] {
        assert!(!reply.headers.contains_key(SET_COOKIE));
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn state_then_browser_then_pkce_checks_expire_only_provider_and_promo_cookies() {
    let (b, mut jar, query) = started(true).await;
    jar.remove(VERIFIER);
    let verifier = callback(&b, &query, &jar, true).await;
    jar.insert(VERIFIER.into(), "invalid short verifier".into());
    let malformed = callback(&b, &query, &jar, true).await;
    jar.remove(BROWSER);
    let missing = callback(&b, &query, &jar, true).await;
    let mismatch = callback(&b, &format!("state=wrong&{query}"), &jar, true).await;
    jar.remove(STATE);
    let no_state = callback(&b, &query, &jar, true).await;
    b.finish().await;
    for res in [&mismatch, &no_state] {
        fragment(res, INVALID_STATE);
    }
    fragment(
        &missing,
        "missing_browser_session&error_message=missing+oauth+browser+session",
    );
    for res in [&verifier, &malformed] {
        fragment(res, "missing_verifier&error_message=missing+pkce+verifier");
    }
    for res in [verifier, malformed, missing, mismatch, no_state] {
        cleanup(&res, true);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn altered_target_or_intent_cannot_convert_a_binding_to_login() {
    let (b, mut jar, query) = started(false).await;
    let original = jar.remove(TARGET).unwrap();
    let mut denied = vec![callback(&b, &query, &jar, false).await];
    let (_, mac) = original.split_once('.').unwrap();
    for value in [
        format!("{}.{}", b.id + 1, mac),
        format!("{original}="),
        "garbage".into(),
        format!("{}.x", b.id),
    ] {
        jar.insert(TARGET.into(), value);
        denied.push(callback(&b, &query, &jar, false).await);
    }
    jar.insert(TARGET.into(), original);
    jar.insert(INTENT.into(), "login".into());
    denied.push(callback(&b, &query, &jar, false).await);
    jar.remove(INTENT);
    denied.push(callback(&b, &query, &jar, false).await);
    jar.remove(TARGET);
    jar.insert(INTENT.into(), "login".into());
    let login = callback(&b, &query, &jar, false).await;
    b.finish().await;
    for reply in denied {
        fragment(&reply, INVALID_BIND);
        cleanup(&reply, false);
    }
    rejected(
        &login,
        501,
        Some("LINUXDO_LOGIN_UNSUPPORTED"),
        "LinuxDo login is not yet supported",
    );
    cleanup(&login, false);
}
async fn snapshot(b: &Binding) -> (String, i64, i64) {
    let row=b.f.db.query_one("SELECT xmin::text, (SELECT count(*) FROM public.pending_auth_sessions WHERE target_user_id=$1), (SELECT count(*) FROM public.auth_identities WHERE user_id=$1) FROM public.users WHERE id=$1",&[&b.id]).await.unwrap();
    (row.get(0), row.get(1), row.get(2))
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn real_start_context_stops_before_unsupported_exchange_without_writes() {
    let mut outcomes = Vec::new();
    for pkce in [false, true] {
        let (b, jar, query) = started(pkce).await;
        b.set("backend_mode_enabled", "true").await;
        let before = snapshot(&b).await;
        let result = callback(&b, &query, &jar, pkce).await;
        let after = snapshot(&b).await;
        b.finish().await;
        outcomes.push((pkce, before, after, result));
    }
    for (secure, before, after, result) in outcomes {
        rejected(
            &result,
            501,
            Some("LINUXDO_EXCHANGE_UNSUPPORTED"),
            "LinuxDo token exchange is not yet supported",
        );
        cleanup(&result, secure);
        assert_eq!(before, after);
        assert!(!String::from_utf8_lossy(&result.body).contains("mock-exchange-only"));
        assert_eq!(result.headers["cache-control"], "no-store");
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn configuration_and_method_errors_never_change_browser_state() {
    let (b, jar, query) = started(false).await;
    let head = b
        .app
        .clone()
        .oneshot(Request::head(API).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let size = callback(&b, &format!("error={}", "x".repeat(16384)), &jar, false).await;
    b.set(SECRET_KEY, "").await;
    let invalid = callback(&b, "error=ignored", &jar, false).await;
    b.set(ENABLED, "false").await;
    let disabled = callback(&b, &query, &jar, false).await;
    b.finish().await;
    assert_eq!(head.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(!head.headers().contains_key(SET_COOKIE));
    rejected(
        &invalid,
        500,
        Some("OAUTH_CONFIG_INVALID"),
        "oauth client secret not configured",
    );
    rejected(
        &disabled,
        404,
        Some("OAUTH_DISABLED"),
        "oauth login is disabled",
    );
    rejected(&size, 413, Some("REQUEST_TOO_LARGE"), "request too large");
    for res in [invalid, disabled, size] {
        assert!(!res.headers.contains_key(SET_COOKIE));
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn provider_errors_do_not_mirror_credentials_or_controls() {
    let (b, jar, query) = started(false).await;
    let mut cases = Vec::new();
    for desc in [
        "mock-exchange-only",
        jar[STATE].as_str(),
        "ACCESS_TOKEN%3Dfixture",
        "Bearer+example",
        "x%0D%0ASet-Cookie%3A+y",
    ] {
        cases.push(
            callback(
                &b,
                &format!("{query}&error=access_denied&error_description={desc}"),
                &jar,
                false,
            )
            .await,
        );
    }
    let unknown = callback(
        &b,
        &format!("{query}&error=mock-exchange-only"),
        &jar,
        false,
    )
    .await;
    let unicode = callback(
        &b,
        &format!(
            "error=access_denied&error_description={}%E4%B8%ADx",
            "a".repeat(510)
        ),
        &jar,
        false,
    )
    .await;
    b.finish().await;
    for reply in cases {
        fragment(&reply, "provider_error&error_message=access_denied");
        assert!(!reply.headers.contains_key(SET_COOKIE));
    }
    fragment(
        &unknown,
        "provider_error&error_message=authorization_failed",
    );
    fragment(
        &unicode,
        &format!(
            "provider_error&error_description={}&error_message=access_denied",
            "a".repeat(510)
        ),
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn rejected_code_never_reaches_the_exchange_boundary() {
    let (b, jar, _) = started(false).await;
    let mut cases = Vec::new();
    for code in ["a%00b", "a%0Ab", "a%FFb", &"a".repeat(4097)] {
        cases.push(
            callback(
                &b,
                &format!("code={code}&state={}", jar[STATE]),
                &jar,
                false,
            )
            .await,
        );
    }
    b.finish().await;
    for reply in cases {
        fragment(
            &reply,
            "missing_params&error_message=missing+code%252Fstate",
        );
        assert!(!reply.headers.contains_key(SET_COOKIE));
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn duplicate_cookie_uses_first_match_and_malformed_or_oversize_states_fail() {
    let (b, jar, query) = started(false).await;
    let mut results = Vec::new();
    for raw in ["bad!", "", &"x".repeat(4097)] {
        let mut req =
            Request::get(format!("{API}?{query}")).header("cookie", format!("{STATE}={raw}"));
        for (name, value) in &jar {
            req = req.header("cookie", format!("{name}={}", B64.encode(value)));
        }
        let res = b
            .app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (parts, body) = res.into_parts();
        results.push(Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes().to_vec(),
        });
    }
    b.finish().await;
    for reply in results {
        fragment(&reply, INVALID_STATE);
        cleanup(&reply, false);
    }
}
