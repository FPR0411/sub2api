//! Real HTTP and loopback SMTP proof for the authenticated mailbox flow.
use super::{
    Fixture, StatusCode, SystemTime, application, capture_verification_mail, panel_config,
    router_json_request, signed_token,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_postgres::Row;

#[path = "bind_cookie.rs"]
mod bind_cookie;
#[path = "identity_start.rs"]
mod identity_start;
#[path = "linuxdo_start.rs"]
mod linuxdo_start;
#[path = "revoke_sessions.rs"]
mod revoke_sessions;
#[path = "session_binding.rs"]
mod session_binding;
#[path = "identity_unbind.rs"]
mod unbind;
#[path = "email_binding_write.rs"]
mod write;

const SEND: &str = "/api/v1/user/account-bindings/email/send-code";
const ALLOWED: &str = "registration_email_suffix_whitelist";
const BLOCKED: &str = "registration_email_blacklist";
const SETTINGS: &[(&str, &str)] = &[
    ("backend_mode_enabled", "false"),
    ("registration_enabled", "false"),
    ("invitation_code_enabled", "false"),
    ("linuxdo_connect_enabled", "false"),
    ("linuxdo_connect_client_id", ""),
    ("linuxdo_connect_client_secret", ""),
    ("linuxdo_connect_redirect_url", ""),
    ("session_binding_enabled", "false"),
    ("totp_enabled", "false"),
    ("auth_source_default_linuxdo_grant_on_first_bind", "false"),
    ("auth_source_default_linuxdo_balance", "1.75"),
    ("auth_source_default_linuxdo_concurrency", "2"),
    ("auth_source_default_linuxdo_subscriptions", "[]"),
    ("auth_source_default_email_grant_on_first_bind", "true"),
    ("auth_source_default_email_balance", "2.25"),
    ("auth_source_default_email_concurrency", "3"),
    ("auth_source_default_email_subscriptions", "[]"),
    ("default_subscriptions", "[]"),
    ("email_verify_enabled", "false"),
    ("force_email_on_third_party_signup", "false"),
    ("turnstile_enabled", "true"),
    ("tencent_captcha_enabled", "false"),
    ("aliyun_captcha_enabled", "false"),
    (ALLOWED, "[]"),
    (BLOCKED, "[]"),
    ("registration_email_domain_quota_enabled", "true"),
    ("smtp_host", "127.0.0.1"),
    ("smtp_port", "0"),
    ("smtp_from", "sender@example.invalid"),
    ("smtp_username", ""),
    ("smtp_password", ""),
    ("smtp_use_tls", "false"),
];

struct Binding {
    f: Fixture,
    id: i64,
    email: String,
    token: String,
    app: axum::Router,
    saved: Vec<Row>,
    listener: TcpListener,
}

impl Binding {
    async fn new() -> Self {
        let mut f = Fixture::new().await;
        let (id, email, version) = f.user("user").await;
        let keys: Vec<_> = SETTINGS.iter().map(|entry| entry.0).collect();
        let saved =
            f.db.query(
                "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
                &[&keys],
            )
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let binding = Self {
            f,
            id,
            token: signed_token(id, &email, "user", version),
            email,
            app: application(panel_config()).unwrap(),
            saved,
            listener,
        };
        for &(key, value) in SETTINGS {
            binding
                .set(key, if key == "smtp_port" { &port } else { value })
                .await;
        }
        binding
    }

    async fn set(&self, key: &str, value: &str) {
        assert!(SETTINGS.iter().any(|setting| setting.0 == key));
        self.f.db.execute(
            "INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
            &[&key, &value],
        ).await.unwrap();
    }

    async fn send(&self, email: &str) -> (StatusCode, Value) {
        router_json_request(
            self.app.clone(),
            "POST",
            SEND,
            &self.token,
            json!({"email":email}),
        )
        .await
    }

    async fn received(&self, email: &str) -> ((StatusCode, Value), (String, String)) {
        let capture = capture_verification_mail(&self.listener);
        let request = self.send(email);
        tokio::pin!(capture);
        tokio::pin!(request);
        tokio::select! {
            mail = &mut capture => (request.await, mail),
            result = &mut request => (result, (String::new(), String::new())),
        }
    }

    async fn finish(mut self) {
        let tx = self.f.db.transaction().await.unwrap();
        let keys: Vec<_> = SETTINGS.iter().map(|entry| entry.0).collect();
        let existed: Vec<&str> = self.saved.iter().map(|row| row.get(0)).collect();
        tx.execute(
            "DELETE FROM public.settings WHERE key=ANY($1) AND NOT(key=ANY($2))",
            &[&keys, &existed],
        )
        .await
        .unwrap();
        for row in &self.saved {
            let key: &str = row.get(0);
            let value: &str = row.get(1);
            let time: SystemTime = row.get(2);
            tx.execute(
                "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
                &[&key, &value, &time],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        self.f.cleanup().await;
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn binding_authenticates_before_body_and_does_not_require_open_registration() {
    let b = Binding::new().await;
    let unauthenticated = router_json_request(b.app.clone(), "POST", SEND, "", Value::Null).await;
    b.set("backend_mode_enabled", "true").await;
    let backend = b.send("not an email").await;
    b.set("backend_mode_enabled", "false").await;
    let invalid = b.send("bad\r\naddress@example.invalid").await;
    let missing = router_json_request(b.app.clone(), "POST", SEND, &b.token, json!({})).await;
    let large = b.send(&"x".repeat(16 * 1024)).await;
    let reserved = b.send("ID@OIDC-CONNECT.INVALID").await;
    b.set("smtp_host", "smtp.example.invalid").await;
    let smtp = b.send(&b.email).await;
    b.finish().await;
    assert_eq!(unauthenticated.0, StatusCode::UNAUTHORIZED);
    assert_eq!(backend.0, StatusCode::FORBIDDEN);
    assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
    assert_eq!(missing.0, StatusCode::BAD_REQUEST);
    assert_eq!(large.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(reserved.1["reason"], "EMAIL_RESERVED");
    assert_eq!(smtp.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(smtp.1["reason"], "EMAIL_NOT_CONFIGURED");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn strict_address_policy_precedes_exact_and_alias_conflicts() {
    let mut b = Binding::new().await;
    let (other, other_email, _) = b.f.user("user").await;
    let alias = other_email.replace('@', "+tag@");
    b.set("smtp_host", "").await;
    b.set(BLOCKED, &json!([alias]).to_string()).await;
    let blocked = b.send(&other_email).await;
    b.set(BLOCKED, "[]").await;
    b.set(ALLOWED, r#"["@allowed.invalid"]"#).await;
    let denied = b.send(&format!("{}@unlisted.invalid", b.f.prefix)).await;
    let denied_existing = b.send(&other_email).await;
    b.set(ALLOWED, r#"["*.example.invalid"]"#).await;
    let exact = b.send(&other_email.to_uppercase()).await;
    let tagged = b.send(&alias).await;
    let owner_alias = b.email.replace('@', "+old@");
    b.f.db
        .execute(
            "UPDATE public.users SET email=$2 WHERE id=$1",
            &[&other, &owner_alias],
        )
        .await
        .unwrap();
    let occupied = b.send(&owner_alias).await;
    b.f.db
        .execute(
            "UPDATE public.users SET deleted_at=now() WHERE id=$1",
            &[&other],
        )
        .await
        .unwrap();
    let deleted = b.send(&owner_alias).await;
    b.set(ALLOWED, "{").await;
    let broken = b.send(&b.email).await;
    b.finish().await;
    assert_eq!(blocked.1["reason"], "EMAIL_BLOCKED");
    for result in [denied, denied_existing] {
        assert_eq!(result.0, StatusCode::BAD_REQUEST);
        assert_eq!(result.1["reason"], "EMAIL_SUFFIX_NOT_ALLOWED");
        assert_eq!(result.1["metadata"]["allowed_suffixes"], "@allowed.invalid");
    }
    for result in [exact, tagged, occupied] {
        assert_eq!(result.0, StatusCode::CONFLICT);
        assert_eq!(result.1["reason"], "EMAIL_EXISTS");
    }
    assert_eq!(deleted.1["reason"], "EMAIL_NOT_CONFIGURED");
    assert_eq!(broken.1["reason"], "SERVICE_UNAVAILABLE");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn own_alias_reaches_exact_normalized_recipient_without_changing_identity() {
    let b = Binding::new().await;
    let alias = b.email.replace('@', "+tag@");
    let (sent, (recipient, code)) = b.received(&alias.to_uppercase()).await;
    let cooldown = b.send(&alias).await;
    let (original, (to, second_code)) = b.received(&b.email).await;
    let unchanged: bool =
        b.f.db
            .query_one(
                "SELECT email=$2 AND password_hash='synthetic-password-0' AND NOT EXISTS
                    (SELECT 1 FROM public.auth_identities WHERE user_id=$1) FROM public.users WHERE id=$1",
                &[&b.id, &b.email],
            )
            .await
            .unwrap()
            .get(0);
    let owner = b.email.clone();
    b.finish().await;
    for result in [sent, original] {
        assert_eq!(result.0, StatusCode::OK);
        assert_eq!(
            result.1,
            json!({"code":0,"message":"success","data":{"message":"Verification code sent successfully"}})
        );
    }
    assert_eq!(recipient, format!("<{alias}>"));
    assert_eq!(to, format!("<{owner}>"));
    assert_eq!(code.len(), 6);
    assert_eq!(second_code.len(), 6);
    assert_eq!(cooldown.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cooldown.1["reason"], "VERIFY_CODE_TOO_FREQUENT");
    assert!(unchanged);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn new_address_shares_exact_address_cooldown_with_public_verification() {
    let b = Binding::new().await;
    let target = format!("{}@sub.example.invalid", b.f.prefix);
    b.set(ALLOWED, r#"["*.example.invalid"]"#).await;
    let (sent, (to, code)) = b.received(&target).await;
    b.set("registration_enabled", "true").await;
    b.set("turnstile_enabled", "false").await;
    let duplicate = router_json_request(
        b.app.clone(),
        "POST",
        "/api/v1/auth/send-verify-code",
        "",
        json!({"email":target}),
    )
    .await;
    b.finish().await;
    assert_eq!(sent.0, StatusCode::OK);
    assert_eq!(to, format!("<{target}>"));
    assert_eq!(code.len(), 6);
    assert_eq!(duplicate.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(duplicate.1["reason"], "VERIFY_CODE_TOO_FREQUENT");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn other_users_googlemail_alias_is_rejected_without_contacting_smtp() {
    let mut b = Binding::new().await;
    let (other, _, _) = b.f.user("user").await;
    let address = format!("{}.test+old@googlemail.com", b.f.prefix);
    let alias = format!("{}test+new@gmail.com", b.f.prefix);
    b.f.db
        .execute(
            "UPDATE public.users SET email=$2 WHERE id=$1",
            &[&other, &address],
        )
        .await
        .unwrap();
    let result = tokio::select! {
        biased;
        _ = b.listener.accept() => None,
        response = b.send(&alias) => Some(response),
    };
    b.finish().await;
    let (status, body) = result.expect("a conflicting inbox reached SMTP");
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["reason"], "EMAIL_EXISTS");
}
