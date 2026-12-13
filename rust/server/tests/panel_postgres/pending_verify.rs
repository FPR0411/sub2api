//! Pending verification may suggest an existing account, not prove its ownership.
use super::*;

const SEND: &str = "/api/v1/auth/oauth/pending/send-verify-code";
const INVALID: &str = "PENDING_AUTH_SESSION_INVALID";
const UNSUPPORTED: &str = "PENDING_AUTH_COMPLETION_UNSUPPORTED";

async fn send(app: &axum::Router, raw: &str, body: &str) -> Reply {
    submit(app, SEND, raw, body).await
}
async fn submit(app: &axum::Router, path: &str, raw: &str, body: &str) -> Reply {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("cookie", raw)
        .header("x-forwarded-proto", "https")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let (parts, body) = app.clone().oneshot(request).await.unwrap().into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}
fn input(email: &str) -> String {
    json!({"email":email.to_ascii_uppercase(),"target_user_id":1,
    "pending_auth_token":"ignored","pending_oauth_token":"ignored","adopt_display_name":true})
    .to_string()
}
async fn create(mock: &Mock) -> (Binding, Jar, String, String) {
    let (b, jar, q) = start_choice(mock).await;
    b.set(VERIFY, "true").await;
    b.set("turnstile_enabled", "false").await;
    let (b, token, raw) = handoff(b, &jar, &q).await;
    (b, jar, token, raw)
}
fn data(r: &Reply) -> Value {
    serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}
fn preserved(r: &Reply, status: u16, reason: &str) {
    assert_eq!(r.status.as_u16(), status);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(SET_COOKIE));
    let v = data(r);
    assert!(v["code"] == status && v["reason"] == reason && v.get("data").is_none());
}
fn expected(email: &str) -> Value {
    json!({"redirect":"/usage","adoption_required":true,"step":"choose_account_action_required",
        "existing_account_bindable":true,"existing_account_email":"","create_account_allowed":true,
        "email_binding_required":true,"force_email_on_signup":true,"choice_reason":"email_verification_required",
        "email":email,"resolved_email":email,"compat_email":"existing@example.invalid","suggested_display_name":"linuxdo_A-1_x"})
}
fn raw_status(r: &Reply, email: &str) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(SET_COOKIE) && !r.headers.contains_key(LOCATION));
    let mut want = expected(email);
    want["auth_result"] = "pending_session".into();
    want["intent"] = "login".into();
    want["provider"] = "linuxdo".into();
    assert!(
        data(r) == want,
        "expected top-level pending status without countdown, tokens or envelope"
    );
}
async fn saved(b: &Binding, token: &str, id: i64, email: &str) -> bool {
    let flow = json!({"completion_response":expected(email),"promo_code":"trial"}).to_string();
    b.f.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.pending_auth_sessions s JOIN public.users u ON u.id=s.target_user_id
          WHERE s.session_token=$1 AND s.intent='login' AND s.target_user_id=$2 AND s.resolved_email=$3
            AND s.local_flow_state=$4::text::jsonb AND s.consumed_at IS NULL AND s.email_verified_at IS NULL
            AND s.password_verified_at IS NULL AND s.totp_verified_at IS NULL AND s.registration_password_hash=''
            AND s.expires_at-s.created_at=interval '15 minutes' AND u.last_login_at IS NULL AND u.balance=12.5
            AND NOT EXISTS(SELECT 1 FROM public.auth_identities WHERE provider_type='linuxdo' AND provider_subject=s.provider_subject)
            AND NOT EXISTS(SELECT 1 FROM public.identity_adoption_decisions WHERE pending_auth_session_id=s.id)
            AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants WHERE user_id=u.id))",
        &[&token,&id,&email,&flow],
    ).await.unwrap().get(0)
}
async fn version(b: &Binding, token: &str) -> i64 {
    b.f.db
        .query_one(
            "SELECT xmin::text::bigint FROM public.pending_auth_sessions WHERE session_token=$1",
            &[&token],
        )
        .await
        .unwrap()
        .get(0)
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn existing_email_returns_raw_choice_and_exchange_remains_read_only() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let address = b.email.clone();
    let body = input(&address);
    let r = send(&b.app, &raw, &body).await;
    let again = send(&b.app, &raw, &body).await;
    let lookup = post(&b.app, &raw, EDITS).await;
    let ok = saved(&b, &token, b.id, &address).await;
    let mail = timeout(Duration::from_millis(60), b.listener.accept()).await;
    clean(b, &jar).await;
    raw_status(&r, &address);
    preserved(&again, 400, INVALID);
    page(&lookup, &expected(&address));
    assert!(ok && mail.is_err());
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn rate_precedes_json_and_captcha_precedes_cookies() {
    let mock = Mock::new().await;
    let (b, jar, _) = start_choice(&mock).await;
    b.set("turnstile_enabled", "true").await;
    let valid = input(&b.email);
    let missing = send(&b.app, "", "{}").await;
    let bad = send(
        &b.app,
        "",
        r#"{"email":"valid@example.invalid","pending_auth_token":42}"#,
    )
    .await;
    let large = send(&b.app, "", &" ".repeat(16385)).await;
    let blocked = send(&b.app, "", &valid).await;
    b.set("tencent_captcha_enabled", "true").await;
    let conflict = send(&b.app, "", &valid).await;
    let limited = send(&b.app, "", "{").await;
    clean(b, &jar).await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    preserved(&large, 413, "REQUEST_TOO_LARGE");
    preserved(&blocked, 503, "TURNSTILE_NOT_CONFIGURED");
    preserved(&conflict, 503, "CAPTCHA_PROVIDER_CONFLICT");
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers["retry-after"], "60");
    assert_eq!(limited.headers["cache-control"], "no-store");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_cookie_pair_authorizes_read_and_foreign_instances_cannot_transition() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let before = version(&b, &token).await;
    let valid = input(&b.email);
    let missing = send(
        &b.app,
        "",
        &json!({"email":b.email,"pending_auth_token":token}).to_string(),
    )
    .await;
    let other = send(
        &b.app,
        &format!(
            "{SESSION}={}; {BROWSER}={}",
            B64.encode(&token),
            B64.encode("other")
        ),
        &valid,
    )
    .await;
    let foreign = send(&crate::application(config(&mock)).unwrap(), &raw, &valid).await;
    let new = send(&b.app, &raw, &input("unused@example.invalid")).await;
    let after = version(&b, &token).await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let logged_out = store.consume_pending_logout(&token, &jar[BROWSER]).await;
    let used = send(&b.app, &raw, &valid).await;
    clean(b, &jar).await;
    denied(&missing, 404, "PENDING_AUTH_SESSION_NOT_FOUND");
    denied(&other, 401, "PENDING_AUTH_BROWSER_MISMATCH");
    preserved(&foreign, 501, UNSUPPORTED);
    preserved(&new, 501, UNSUPPORTED);
    assert_eq!(before, after);
    assert!(logged_out.unwrap());
    denied(&used, 401, "PENDING_AUTH_SESSION_CONSUMED");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn duplicate_normalized_accounts_are_a_conflict_not_an_implicit_target() {
    let mock = Mock::new().await;
    let (mut b, jar, token, raw) = create(&mock).await;
    let (other, _, _) = b.f.user("user").await;
    b.f.db
        .execute(
            "UPDATE public.users SET email=$1 WHERE id=$2",
            &[&format!(" {} ", b.email.to_ascii_uppercase()), &other],
        )
        .await
        .unwrap();
    let before = version(&b, &token).await;
    let r = send(&b.app, &raw, &input(&b.email)).await;
    let after = version(&b, &token).await;
    clean(b, &jar).await;
    preserved(&r, 409, "USER_EMAIL_CONFLICT");
    assert_eq!(before, after);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn competing_addresses_select_only_one_account_without_ownership() {
    let mock = Mock::new().await;
    let (mut b, jar, token, raw) = create(&mock).await;
    let (other, second, _) = b.f.user("user").await;
    let first = b.email.clone();
    let a = input(&first);
    let d = input(&second);
    let (one, two) = tokio::join!(send(&b.app, &raw, &a), send(&b.app, &raw, &d));
    let (r, lost, id, email) = if one.status == StatusCode::OK {
        (one, two, b.id, first)
    } else {
        (two, one, other, second)
    };
    let persisted = saved(&b, &token, id, &email).await;
    let lookup = post(&b.app, &raw, EDITS).await;
    clean(b, &jar).await;
    raw_status(&r, &email);
    preserved(&lost, 400, INVALID);
    assert!(persisted);
    page(&lookup, &expected(&email));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn lock_failure_does_not_advance_the_receipt_or_change_the_session() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let before = version(&b, &token).await;
    let body = input(&b.email);
    let email = b.email.clone();
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.pending_auth_sessions WHERE session_token=$1 FOR UPDATE",
            &[&token],
        )
        .await
        .unwrap();
    let blocked = timeout(Duration::from_secs(3), send(&b.app, &raw, &body)).await;
    b.f.db.batch_execute("ROLLBACK").await.unwrap();
    let after = version(&b, &token).await;
    let retry = send(&b.app, &raw, &body).await;
    clean(b, &jar).await;
    preserved(
        &blocked.expect("bounded lock wait"),
        503,
        "SERVICE_UNAVAILABLE",
    );
    assert_eq!(before, after);
    raw_status(&retry, &email);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn policy_read_failure_preserves_the_untargeted_session() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let body = input(&b.email);
    let email = b.email.clone();
    let before = version(&b, &token).await;
    b.set(FORCE, &"x".repeat(16385)).await;
    let blocked = send(&b.app, &raw, &body).await;
    let after = version(&b, &token).await;
    b.set(FORCE, "false").await;
    let retry = send(&b.app, &raw, &body).await;
    clean(b, &jar).await;
    preserved(&blocked, 503, "SERVICE_UNAVAILABLE");
    assert_eq!(before, after);
    raw_status(&retry, &email);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn account_or_bind_login_context_is_not_registration() {
    let mock = Mock::new().await;
    let (b, jar, q) = start_choice(&mock).await;
    let q = matched(&b, &q);
    let (b, token, raw) = handoff(b, &jar, &q).await;
    b.set("turnstile_enabled", "false").await;
    let body = input(&b.email);
    let targeted = send(&b.app, &raw, &body).await;
    b.f.db.execute("UPDATE public.pending_auth_sessions SET target_user_id=NULL, local_flow_state=jsonb_set(local_flow_state,'{completion_response,step}',to_jsonb(' BIND_LOGIN_REQUIRED '::text)) WHERE session_token=$1",&[&token]).await.unwrap();
    let binding = send(&b.app, &raw, &body).await;
    b.f.db.execute("UPDATE public.pending_auth_sessions SET expires_at=now()-interval '1 second' WHERE session_token=$1",&[&token]).await.unwrap();
    let expired = send(&b.app, &raw, &body).await;
    clean(b, &jar).await;
    preserved(&targeted, 400, INVALID);
    preserved(&binding, 400, INVALID);
    denied(&expired, 401, "PENDING_AUTH_SESSION_EXPIRED");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unsafe_avatar_is_not_persisted_in_completion_or_disclosed() {
    let mock = Mock::new().await;
    let (b, jar, q) = start_choice(&mock).await;
    b.set(VERIFY, "true").await;
    b.set("turnstile_enabled", "false").await;
    let (b, token, raw) = handoff(b, &jar, &q.replace("profile-root", "profile-untrusted")).await;
    let before = version(&b, &token).await;
    let response = send(&b.app, &raw, &input(&b.email)).await;
    let after = version(&b, &token).await;
    clean(b, &jar).await;
    preserved(&response, 501, UNSUPPORTED);
    assert_eq!(after, before);
    assert!(!String::from_utf8_lossy(&response.body).contains("elsewhere.invalid"));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_candidate_invalidates_the_submitted_choice() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let address = b.email.clone();
    let body = input(&address);
    let response = send(&b.app, &raw, &body).await;
    let before = version(&b, &token).await;
    b.f.db
        .execute(
            "UPDATE public.users SET username='changed' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let exchange = post(&b.app, &raw, EDITS).await;
    let after = version(&b, &token).await;
    clean(b, &jar).await;
    raw_status(&response, &address);
    assert_eq!(before, after);
    denied(&exchange, 404, "PENDING_AUTH_SESSION_NOT_FOUND");
}

#[path = "pending_mail.rs"]
mod mail;

#[path = "pending_create.rs"]
mod account;

#[path = "pending_bind_login.rs"]
mod bind_login;
