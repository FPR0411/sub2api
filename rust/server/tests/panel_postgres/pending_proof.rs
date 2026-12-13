//! Preflight can check a delivered code but must not spend it on a 501.
use super::*;
use zeroize::Zeroizing;
const OPEN: &str = "registration_enabled";
const BAD: &str = "INVALID_VERIFY_CODE";
const LIMIT: &str = "VERIFY_CODE_MAX_ATTEMPTS";
const REQUIRED: &str = "EMAIL_VERIFY_REQUIRED";
const CREATE: &str = "/api/v1/auth/oauth/pending/create-account";
async fn check(b: &Binding, raw: &str, email: &str, code: &str) -> Reply {
    let body = Zeroizing::new(
        json!({"email":email.to_ascii_uppercase(),"password":"fixture-only","verify_code":code})
            .to_string(),
    );
    submit(&b.app, CREATE, raw, &body).await
}
async fn deliver(b: &Binding, raw: &str) -> Zeroizing<String> {
    deliver_to(b, raw, NEW).await
}
async fn deliver_to(b: &Binding, raw: &str, address: &str) -> Zeroizing<String> {
    let body = input(address);
    let (sent, mail) = tokio::join!(
        send(&b.app, raw, &body),
        timeout(
            Duration::from_secs(4),
            capture_verification_mail(&b.listener)
        )
    );
    let (email, code) = mail.expect("loopback capture");
    delivered((sent, email == format!("<{address}>") && code.len() == 6));
    Zeroizing::new(code)
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn registration_switch_and_reserved_domains_precede_required_proof() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let before = version(&b, &token).await;
    let closed = check(&b, &raw, NEW, "").await;
    let reserved = "test@linuxdo-connect.invalid";
    let closed_reserved = check(&b, &raw, reserved, "").await;
    b.set(OPEN, "true").await;
    let blocked = check(&b, &raw, reserved, "").await;
    let blank = check(&b, &raw, NEW, " \t").await;
    let absent = submit(
        &b.app,
        CREATE,
        &raw,
        &json!({"email":NEW,"password":"fixture-only"}).to_string(),
    )
    .await;
    let unknown = check(&b, &raw, NEW, "unused").await;
    let unchanged = quiet(&b).await && before == version(&b, &token).await;
    clean(b, &jar).await;
    for r in [closed, closed_reserved] {
        preserved(&r, 403, "REGISTRATION_DISABLED");
    }
    preserved(&blocked, 400, "EMAIL_RESERVED");
    preserved(&blank, 400, REQUIRED);
    preserved(&absent, 400, REQUIRED);
    preserved(&unknown, 400, BAD);
    assert!(unchanged);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_exact_mailbox_can_retry_a_valid_code_without_consuming_it_on_501() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let before = version(&b, &token).await;
    let code = deliver(&b, &raw).await;
    b.set(OPEN, "true").await;
    let alias = check(&b, &raw, "new.pending@example.invalid", &code).await;
    let wrong = check(&b, &raw, NEW, "wrong!").await;
    let mut tries = Vec::new();
    for _ in 0..6 {
        tries.push(check(&b, &raw, NEW, &format!("  {}\t", code.as_str())).await);
    }
    let body = Zeroizing::new(format!(
        r#"{{"email":"{NEW}","password":"fixture-only","verify_code":"wrong","VERIFY_CODE":"{}","verify_code":null}}"#,
        code.as_str()
    ));
    let last = submit(&b.app, CREATE, &raw, &body).await;
    let unchanged = version(&b, &token).await == before && quiet(&b).await;
    let cooldown = send(&b.app, &raw, &input(NEW)).await;
    clean(b, &jar).await;
    preserved(&alias, 400, BAD);
    preserved(&wrong, 400, BAD);
    for r in tries.iter().chain([&last]) {
        preserved(r, 501, UNSUPPORTED);
        assert!(!String::from_utf8_lossy(&r.body).contains(code.as_str()));
    }
    preserved(&cooldown, 429, COOL);
    assert!(unchanged);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_wrong_codes_share_one_five_attempt_budget() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let before = version(&b, &token).await;
    let code = deliver(&b, &raw).await;
    let closed = check(&b, &raw, NEW, "wrong!").await;
    b.set(OPEN, "true").await;
    let empty = check(&b, &raw, NEW, "").await;
    let wrong = || check(&b, &raw, NEW, "wrong!");
    let (a, d, e, f, g, h) = tokio::join!(wrong(), wrong(), wrong(), wrong(), wrong(), wrong());
    let final_try = check(&b, &raw, NEW, &code).await;
    let same = before == version(&b, &token).await;
    clean(b, &jar).await;
    let mut replies = [a, d, e, f, g, h];
    replies.sort_by_key(|r| r.status.as_u16());
    for r in &replies[..4] {
        preserved(r, 400, BAD);
    }
    for r in &replies[4..] {
        preserved(r, 429, LIMIT);
    }
    preserved(&closed, 403, "REGISTRATION_DISABLED");
    preserved(&empty, 400, REQUIRED);
    preserved(&final_try, 429, LIMIT);
    assert!(same);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn failed_delivery_never_confers_proof_or_uses_an_attempt() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let before = version(&b, &token).await;
    b.set(OPEN, "true").await;
    let body = input(NEW);
    let app = b.app.clone();
    let request = send(&app, &raw, &body);
    tokio::pin!(request);
    let failed = tokio::select! {r=&mut request=>r,socket=b.listener.accept()=>{drop(socket.unwrap());request.await}};
    let mut replies = Vec::new();
    for _ in 0..6 {
        replies.push(check(&b, &raw, NEW, "wrong!").await);
    }
    let same = before == version(&b, &token).await;
    clean(b, &jar).await;
    preserved(&failed, 503, "EMAIL_SEND_UNAVAILABLE");
    for r in replies {
        preserved(&r, 400, BAD);
    }
    assert!(same);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn forced_signup_requires_proof_even_when_password_signup_does_not() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready_with_policy(&mock, FORCE).await;
    let before = version(&b, &token).await;
    b.set(OPEN, "true").await;
    let required = check(&b, &raw, NEW, "").await;
    let code = deliver(&b, &raw).await;
    let wrong = check(&b, &raw, NEW, "wrong!").await;
    let valid = check(&b, &raw, NEW, &code).await;
    let unchanged = before == version(&b, &token).await;
    clean(b, &jar).await;
    preserved(&required, 400, REQUIRED);
    preserved(&wrong, 400, BAD);
    preserved(&valid, 501, UNSUPPORTED);
    assert!(unchanged);
}

#[path = "pending_eligibility.rs"]
mod eligibility;
