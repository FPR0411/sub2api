//! New mailboxes receive a code, not a session, grant or proof.
use super::*;
use crate::capture_verification_mail;
use tokio::net::TcpListener;

const NEW: &str = "new.pending+case@example.invalid";
const QUOTA: &str = "registration_email_domain_quota_enabled";
const ALLOW: &str = "registration_email_suffix_whitelist";
const BLOCK: &str = "registration_email_blacklist";
const COOL: &str = "VERIFY_CODE_TOO_FREQUENT";

async fn ready(mock: &Mock) -> (Binding, Jar, String, String) {
    ready_with_policy(mock, VERIFY).await
}
async fn ready_with_policy(mock: &Mock, setting: &str) -> (Binding, Jar, String, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = config(mock);
    cfg.linuxdo_connect.local_mail_capture = Some(addr);
    let (mut b, jar, q) = configured_login(cfg).await;
    b.listener = listener;
    b.set("smtp_port", &addr.port().to_string()).await;
    b.set(setting, "true").await;
    b.set("turnstile_enabled", "false").await;
    let (b, token, raw) = handoff(b, &jar, &q).await;
    (b, jar, token, raw)
}
async fn quiet(b: &Binding) -> bool {
    timeout(Duration::from_millis(60), b.listener.accept())
        .await
        .is_err()
}
async fn accepted(b: &Binding, raw: &str, email: &str) -> (Reply, bool) {
    let body = input(email);
    let request = send(&b.app, raw, &body);
    tokio::pin!(request);
    tokio::select! {
        reply=&mut request=>(reply,false),
        (recipient,code)=capture_verification_mail(&b.listener)=>{
            let ok=recipient==format!("<{email}>") && code.len()==6 && code.bytes().all(|c|c.is_ascii_digit());
            (request.await,ok)
        }
    }
}
fn delivered((reply, ok): (Reply, bool)) {
    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        ok,
        "expected one six-digit message at the exact lowercase mailbox"
    );
    page(
        &reply,
        &json!({"message":"Verification code sent successfully","countdown":60}),
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn exact_mailbox_receives_code_when_password_registration_is_closed() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    b.set("registration_enabled", "false").await;
    let before = version(&b, &token).await;
    let first = accepted(&b, &raw, NEW).await;
    let second = send(&b.app, &raw, &json!({"email":NEW}).to_string()).await;
    let untouched = version(&b, &token).await == before && quiet(&b).await;
    let choice = post(&b.app, &raw, EDITS).await;
    clean(b, &jar).await;
    delivered(first);
    preserved(&second, 429, COOL);
    assert!(untouched);
    assert_eq!(choice.status, StatusCode::OK);
    assert!(data(&choice)["data"]["step"] == "create_account_required");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn reserved_blacklisted_and_over_quota_addresses_stop_before_delivery() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let before = version(&b, &token).await;
    let reserved = send(&b.app, &raw, &input("linuxdo-1@linuxdo-connect.invalid")).await;
    b.set(BLOCK, &json!([NEW]).to_string()).await;
    b.set(ALLOW, r#"["@allowed.invalid"]"#).await;
    let blocked = send(&b.app, &raw, &input(NEW)).await;
    b.set(BLOCK, "[]").await;
    let quota = send(&b.app, &raw, &input(NEW)).await;
    b.set(QUOTA, "false").await;
    let suffix = send(&b.app, &raw, &input(NEW)).await;
    let outside = send(&b.app, &raw, &input("lost@elsewhere.invalid")).await;
    let untouched = quiet(&b).await && version(&b, &token).await == before;
    clean(b, &jar).await;
    preserved(&reserved, 400, "EMAIL_RESERVED");
    preserved(&blocked, 400, "EMAIL_BLOCKED");
    preserved(&quota, 400, "EMAIL_DOMAIN_REGISTRATION_LIMIT");
    preserved(&suffix, 400, "EMAIL_SUFFIX_NOT_ALLOWED");
    preserved(&outside, 501, UNSUPPORTED);
    assert!(untouched);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn smtp_rejection_does_not_fake_success_or_bypass_cooldown() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let before = version(&b, &token).await;
    let body = input(NEW);
    let app = b.app.clone();
    let request = send(&app, &raw, &body);
    tokio::pin!(request);
    let (failed, seen) = tokio::select! {
        result=&mut request=>(result,false),
        socket=b.listener.accept()=>{drop(socket.unwrap());(request.await,true)}
    };
    let retry = send(&b.app, &raw, &body).await;
    let another = accepted(&b, &raw, "other@example.invalid").await;
    let untouched = quiet(&b).await && version(&b, &token).await == before;
    clean(b, &jar).await;
    preserved(&failed, 503, "EMAIL_SEND_UNAVAILABLE");
    preserved(&retry, 429, COOL);
    assert!(seen && untouched);
    delivered(another);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn database_cannot_redirect_delivery_or_enable_authenticated_smtp() {
    let mock = Mock::new().await;
    let (b, jar, _, raw) = ready(&mock).await;
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let body = input(NEW);
    b.set(
        "smtp_port",
        &second.local_addr().unwrap().port().to_string(),
    )
    .await;
    let reroute = send(&b.app, &raw, &body).await;
    b.set(
        "smtp_port",
        &b.listener.local_addr().unwrap().port().to_string(),
    )
    .await;
    b.set("smtp_username", "test").await;
    let auth = send(&b.app, &raw, &body).await;
    b.set("smtp_username", "").await;
    let none = quiet(&b).await
        && timeout(Duration::from_millis(60), second.accept())
            .await
            .is_err();
    let first = accepted(&b, &raw, NEW).await;
    clean(b, &jar).await;
    preserved(&reroute, 503, "EMAIL_NOT_CONFIGURED");
    preserved(&auth, 503, "EMAIL_NOT_CONFIGURED");
    assert!(none);
    delivered(first);
}

#[test]
fn runtime_json_and_ordinary_programmatic_settings_cannot_enable_capture() {
    let value = json!({"linuxdo_connect":{"local_mail_capture":"127.0.0.1:2525"}});
    assert!(crate::RuntimeConfig::from_json(value.to_string().as_bytes()).is_err());
    let mut cfg = crate::panel_config();
    cfg.linuxdo_connect.local_mail_capture = Some("127.0.0.1:2525".parse().unwrap());
    assert!(cfg.validate().is_err());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_high_port_ipv4_loopback_capture_is_permitted() {
    let mock = Mock::new().await;
    let mut cfg = config(&mock);
    for addr in [
        "127.0.0.1:25",
        "192.0.2.1:2525",
        "0.0.0.0:2525",
        "[::1]:2525",
    ] {
        cfg.linuxdo_connect.local_mail_capture = Some(addr.parse().unwrap());
        assert!(cfg.validate().is_err());
    }
    cfg.linuxdo_connect.local_mail_capture = Some("127.0.0.1:2525".parse().unwrap());
    assert!(cfg.validate().is_ok());
}

// Hold the pending row, wait for the actual waiter, and commit the policy or
// account change only then. No timing assumption about the request start.
async fn while_waiting(b: &Binding, token: &str, raw: &str, email: &str) -> (Reply, bool) {
    let body = input(email);
    b.f.db
        .query_one(
            "SELECT id FROM public.pending_auth_sessions WHERE session_token=$1 FOR UPDATE",
            &[&token],
        )
        .await
        .unwrap();
    let request = send(&b.app, raw, &body);
    tokio::pin!(request);
    let wait = timeout(Duration::from_secs(2), async {
        loop {
            let blocked: bool =
                b.f.db
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted
                 AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    });
    let (result, waited) = tokio::select! {
        response=&mut request=>(Some(response),false),
        result=wait=>(None,result.is_ok()),
    };
    b.f.db.batch_execute("COMMIT").await.unwrap();
    match result {
        Some(reply) => (reply, false),
        None => (request.await, waited),
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn captcha_activated_during_session_wait_blocks_the_mail() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let before = version(&b, &token).await;
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.set("turnstile_enabled", "true").await;
    let (reply, waited) = while_waiting(&b, &token, &raw, NEW).await;
    let unchanged = before == version(&b, &token).await && quiet(&b).await;
    clean(b, &jar).await;
    assert!(waited);
    preserved(&reply, 503, "TURNSTILE_NOT_CONFIGURED");
    assert!(unchanged);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn new_owner_during_wait_wins_over_smtp_and_quota() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let email = b.email.clone();
    b.set("smtp_host", "").await;
    b.set(BLOCK, &json!([email]).to_string()).await;
    b.f.db
        .execute(
            "UPDATE public.users SET email='placeholder-'||email WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .execute(
            "UPDATE public.users SET email=$1 WHERE id=$2",
            &[&email, &b.id],
        )
        .await
        .unwrap();
    let (reply, waited) = while_waiting(&b, &token, &raw, &email).await;
    let ok = saved(&b, &token, b.id, &email).await && quiet(&b).await;
    clean(b, &jar).await;
    assert!(waited);
    raw_status(&reply, &email);
    assert!(ok);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn smtp_wait_holds_no_session_lock_and_duplicate_send_is_cooled() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let body = input(NEW);
    let app = b.app.clone();
    let request = send(&app, &raw, &body);
    tokio::pin!(request);
    let (first, second, free) = tokio::select! {
        first=&mut request=>(first,None,false),
        socket=b.listener.accept()=>{
            let socket=socket.unwrap();
            let free = b.f.db.query_one(
                "SELECT id FROM public.pending_auth_sessions WHERE session_token=$1 FOR UPDATE NOWAIT",
                &[&token],
            ).await.is_ok();
            let duplicate=send(&app,&raw,&body).await;
            drop(socket);(request.await,Some(duplicate),free)
        }
    };
    let none = quiet(&b).await;
    clean(b, &jar).await;
    assert!(free && none);
    preserved(&first, 503, "EMAIL_SEND_UNAVAILABLE");
    preserved(&second.unwrap(), 429, COOL);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn inactive_or_stale_candidate_is_not_an_available_mailbox() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    b.f.db
        .execute(
            "UPDATE public.users SET status='disabled' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let before = version(&b, &token).await;
    let inactive = send(&b.app, &raw, &input(&b.email)).await;
    b.set(VERIFY, "false").await;
    let stale = send(&b.app, &raw, &input(NEW)).await;
    let untouched = quiet(&b).await && before == version(&b, &token).await;
    clean(b, &jar).await;
    preserved(&inactive, 501, UNSUPPORTED);
    denied(&stale, 404, "PENDING_AUTH_SESSION_NOT_FOUND");
    assert!(untouched);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn captcha_change_cannot_clear_a_live_choice_or_weaken_send_code() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let email = b.email.clone();
    let before = version(&b, &token).await;
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.set("turnstile_enabled", "true").await;
    let (reply, waited) = while_waiting(&b, &token, &raw, &email).await;
    let unchanged = before == version(&b, &token).await && quiet(&b).await;
    b.set("turnstile_enabled", "false").await;
    let retry = send(&b.app, &raw, &input(&email)).await;
    clean(b, &jar).await;
    assert!(waited && unchanged);
    preserved(&reply, 503, "TURNSTILE_NOT_CONFIGURED");
    raw_status(&retry, &email);
}

#[path = "pending_proof.rs"]
mod proof;
