//! The existing-account branch reports a suggestion, never authentication.
use super::*;
const PATH: &str = "/api/v1/auth/oauth/pending/create-account";
const MODE: &str = "backend_mode_enabled";
fn form(email: &str) -> String {
    json!({"email":email.to_ascii_uppercase(),"password":"fixture-only","verify_code":"unused",
        "invitation_code":"unused","turnstile_token":"mock","tencent_captcha_ticket":null,
        "tencent_captcha_randstr":"","aff_code":"ignored","adopt_display_name":true,
        "adopt_avatar":false,"target_user_id":-1,"pending_oauth_token":123})
    .to_string()
}
async fn account(app: &axum::Router, raw: &str, body: &str) -> Reply {
    submit(app, PATH, raw, body).await
}
fn invalid(r: &Reply) {
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(SET_COOKIE));
    assert!(data(r)["code"] == 400 && !String::from_utf8_lossy(&r.body).contains("fixture-only"));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn choice_precedes_new_user_gates_and_does_not_record_submitted_proofs() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    b.set(MODE, "true").await;
    b.set("turnstile_enabled", "true").await;
    let email = b.email.clone();
    let body = form(&email);
    let send_blocked = send(&b.app, &raw, &input(&email)).await;
    let chosen = account(&b.app, &raw, &body).await;
    let duplicate = account(&b.app, &raw, &body).await;
    let stored = saved(&b, &token, b.id, &email).await;
    let silent = timeout(Duration::from_millis(60), b.listener.accept())
        .await
        .is_err();
    b.set(MODE, "false").await;
    let lookup = post(&b.app, &raw, EDITS).await;
    clean(b, &jar).await;
    raw_status(&chosen, &email);
    preserved(&send_blocked, 503, "TURNSTILE_NOT_CONFIGURED");
    preserved(&duplicate, 400, INVALID);
    page(&lookup, &expected(&email));
    assert!(stored && silent);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn new_mailbox_checks_mode_then_captcha_without_changing_the_session() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    let body = form("create-test@example.invalid");
    let before = version(&b, &token).await;
    b.set(MODE, "true").await;
    b.set("turnstile_enabled", "true").await;
    let admin = account(&b.app, &raw, &body).await;
    b.set(MODE, "false").await;
    let captcha = account(&b.app, &raw, &body).await;
    b.set("turnstile_enabled", "false").await;
    let unresolved = account(&b.app, &raw, &body).await;
    let untouched = version(&b, &token).await == before
        && timeout(Duration::from_millis(60), b.listener.accept())
            .await
            .is_err();
    let absent:bool=b.f.db.query_one("SELECT NOT EXISTS(SELECT 1 FROM public.users WHERE lower(trim(email))='create-test@example.invalid')",&[]).await.unwrap().get(0);
    clean(b, &jar).await;
    preserved(&admin, 403, "BACKEND_MODE_ADMIN_ONLY");
    preserved(&captcha, 503, "TURNSTILE_NOT_CONFIGURED");
    preserved(&unresolved, 501, UNSUPPORTED);
    assert!(absent && untouched);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn malformed_fields_rejected_before_cookies_and_rate_is_independent() {
    let mock = Mock::new().await;
    let (b, jar, _) = start_choice(&mock).await;
    let mut bad = Vec::new();
    for field in [
        "password",
        "verify_code",
        "invitation_code",
        "turnstile_token",
        "tencent_captcha_ticket",
        "tencent_captcha_randstr",
        "aff_code",
        "adopt_display_name",
        "adopt_avatar",
    ] {
        let mut v: Value = serde_json::from_str(&form(&b.email)).unwrap();
        v[field] = json!(1);
        bad.push(account(&b.app, "", &v.to_string()).await);
    }
    let large = account(&b.app, "", &" ".repeat(16385)).await;
    let limited = account(&b.app, "", "{").await;
    let independent = send(&b.app, "", &input(&b.email)).await;
    clean(b, &jar).await;
    for r in bad {
        invalid(&r);
    }
    preserved(&large, 413, "REQUEST_TOO_LARGE");
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers["retry-after"], "60");
    assert_eq!(limited.headers["cache-control"], "no-store");
    preserved(&independent, 503, "TURNSTILE_NOT_CONFIGURED");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn six_characters_not_six_bytes_and_null_strings_keep_previous_value() {
    let mock = Mock::new().await;
    let (b, jar, _, raw) = create(&mock).await;
    let mut bad = Vec::new();
    let email = b.email.clone();
    for body in [
        input(&email),
        form("invalid"),
        json!({"email":email,"password":null}).to_string(),
        json!({"email":email,"password":"\u{4e00}".repeat(5)}).to_string(),
        format!("{} []", form(&email)),
    ] {
        bad.push(account(&b.app, &raw, &body).await);
    }
    let body = format!(
        r#"{{"EMAIL":"{email}","email":null,"Password":"{}","password":null,"adopt_avatar":null,"adopt_display_name":null}}"#,
        "\u{4e00}".repeat(6)
    );
    let good = account(&b.app, &raw, &body).await;
    clean(b, &jar).await;
    for r in bad {
        invalid(&r);
    }
    raw_status(&good, &email);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_the_issuing_browser_can_choose_and_logout_wins() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = create(&mock).await;
    b.set("turnstile_enabled", "true").await;
    let before = version(&b, &token).await;
    let body =
        json!({"password":"fixture-only","email":b.email,"pending_auth_token":token}).to_string();
    let missing = account(&b.app, "", &body).await;
    let wrong = account(
        &b.app,
        &format!(
            "{SESSION}={}; {BROWSER}={}",
            B64.encode(&token),
            B64.encode("other")
        ),
        &body,
    )
    .await;
    let other = account(&crate::application(config(&mock)).unwrap(), &raw, &body).await;
    let untouched = before == version(&b, &token).await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let logged_out = store.consume_pending_logout(&token, &jar[BROWSER]).await;
    let used = account(&b.app, &raw, &body).await;
    clean(b, &jar).await;
    denied(&missing, 404, "PENDING_AUTH_SESSION_NOT_FOUND");
    denied(&wrong, 401, "PENDING_AUTH_BROWSER_MISMATCH");
    preserved(&other, 501, UNSUPPORTED);
    denied(&used, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert!(untouched && logged_out.unwrap());
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn create_and_send_can_only_select_one_candidate() {
    let mock = Mock::new().await;
    let (mut b, jar, token, raw) = create(&mock).await;
    let (other, second, _) = b.f.user("user").await;
    let first = b.email.clone();
    let a = form(&first);
    let d = input(&second);
    let (one, two) = tokio::join!(account(&b.app, &raw, &a), send(&b.app, &raw, &d));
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
async fn ambiguous_mailbox_precedes_admin_mode_and_does_not_set_target() {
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
    b.set(MODE, "true").await;
    let before = version(&b, &token).await;
    let r = account(&b.app, &raw, &form(&b.email)).await;
    let after = version(&b, &token).await;
    clean(b, &jar).await;
    preserved(&r, 409, "USER_EMAIL_CONFLICT");
    assert_eq!(before, after);
}
