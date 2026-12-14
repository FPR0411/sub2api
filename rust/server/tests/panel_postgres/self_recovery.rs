//! Serial, opt-in test of the public password recovery flow with a pinned SMTP sink.
use super::*;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

const FORGOT: &str = "/api/v1/auth/forgot-password";
const RESET: &str = "/api/v1/auth/reset-password";
const OLD: &str = "synthetic-original-password";
const NEW: &str = "synthetic-replacement-password";

fn configured(listener: &TcpListener) -> axum::Router {
    let mut config = panel_config();
    config.panel.as_mut().unwrap().local_mail_capture = Some(listener.local_addr().unwrap());
    application(config).unwrap()
}

async fn post(app: &axum::Router, path: &str, data: Value) -> (StatusCode, Value) {
    router_json_request(app.clone(), "POST", path, "", data).await
}

async fn capture(listener: &TcpListener, email: &str) -> String {
    let mut smtp = BufReader::new(listener.accept().await.unwrap().0);
    smtp.get_mut()
        .write_all(b"220 synthetic\r\n")
        .await
        .unwrap();
    let mut line = String::new();
    let mut data = false;
    let mut recipient = false;
    let mut token = None;
    while smtp.read_line(&mut line).await.unwrap() != 0 {
        let text = line.trim_end();
        if data && text != "." {
            if let Some(query) = text.strip_prefix("http://127.0.0.1:8080/reset-password?") {
                let fields: std::collections::HashMap<_, _> =
                    form_urlencoded::parse(query.as_bytes())
                        .into_owned()
                        .collect();
                assert!(fields.get("email").is_some_and(|s| s == email));
                token = fields.get("token").cloned();
            }
        } else if text == "DATA" {
            data = true;
            smtp.get_mut().write_all(b"354 send\r\n").await.unwrap();
        } else {
            if text.starts_with("RCPT TO:") {
                assert!(text == format!("RCPT TO:<{email}>"));
                recipient = true;
            }
            smtp.get_mut().write_all(b"250 ok\r\n").await.unwrap();
        }
        line.clear();
    }
    assert!(recipient);
    let token = token.expect("local recovery URL");
    assert!(token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()));
    token
}

async fn set(f: &Fixture, key: &str, value: &str) {
    f.db.execute("INSERT INTO public.settings(key,value) VALUES ($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&key,&value]).await.unwrap();
}

async fn exercise(f: &mut Fixture, listener: &TcpListener) {
    let (id, email, _) = f.user("user").await;
    let (_, another, _) = f.user("user").await;
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let hash = worker.hash(OLD.as_bytes()).await.unwrap();
    f.db.execute(
        "UPDATE public.users SET password_hash=$2 WHERE id=$1",
        &[&id, &hash.expose_hash()],
    )
    .await
    .unwrap();
    f.db.execute("INSERT INTO public.mcp_oauth_grants(id,client_id,client_name,user_id,token_version,resource,scope,created_at,expires_at)
        VALUES($1,'fixture','fixture',$2,0,'https://example.invalid/mcp','user',now(),now()+interval '1 day')", &[&format!("test-recovery-{id}"),&id]).await.unwrap();
    let payload = json!({"email":email});
    let reset = |address: &str, token: &str, password: &str| json!({"email":address,"token":token,"new_password":password});
    let gates = configured(listener);
    let disabled = post(&gates, FORGOT, payload.clone()).await;
    assert_eq!(disabled.0, StatusCode::FORBIDDEN);
    assert_eq!(disabled.1["reason"], "PASSWORD_RESET_DISABLED");
    assert_eq!(
        post(&gates, RESET, reset(&email, "invalid", NEW)).await.1["reason"],
        "PASSWORD_RESET_DISABLED"
    );
    set(f, "email_verify_enabled", "true").await;
    set(f, "password_reset_enabled", "false").await;
    assert_eq!(
        post(&gates, FORGOT, payload.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    set(f, "password_reset_enabled", "true").await;
    set(f, "turnstile_enabled", "true").await;
    assert!(!post(&gates, FORGOT, payload.clone()).await.0.is_success());
    set(f, "turnstile_enabled", "false").await;
    set(f, "backend_mode_enabled", "true").await;
    assert_eq!(
        post(&gates, FORGOT, payload.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    set(f, "backend_mode_enabled", "false").await;
    let unpinned = application(panel_config()).unwrap();
    assert_eq!(
        post(&unpinned, FORGOT, payload.clone()).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    let app = configured(listener);
    let login = |password: &str| {
        post(
            &app,
            "/api/v1/auth/login",
            json!({"email":email,"password":password}),
        )
    };
    let initial = login(OLD).await;
    assert_eq!(initial.0, StatusCode::OK);
    let access = initial.1["data"]["access_token"].as_str().unwrap();
    let refresh = initial.1["data"]["refresh_token"].as_str().unwrap();
    let unknown = post(
        &app,
        FORGOT,
        json!({"email": format!("{}-99@example.invalid",f.prefix)}),
    )
    .await;
    assert_eq!(unknown.0, StatusCode::OK);
    assert_eq!(
        unknown.1,
        json!({"code":0,"message":"success","data":{"message":"If your email is registered, you will receive a password reset link shortly."}})
    );
    let (sent, token) = tokio::join!(
        post(&app, FORGOT, payload.clone()),
        tokio::time::timeout(Duration::from_secs(5), capture(listener, &email))
    );
    assert_eq!(sent, unknown);
    let token = token.unwrap();
    for _ in 0..3 {
        assert_eq!(post(&app, FORGOT, payload.clone()).await, unknown);
    }
    assert_eq!(
        post(&app, FORGOT, payload).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );

    let valid = reset(&email, &token, NEW);
    let invalid = post(&app, RESET, reset(&email, "wrong", NEW)).await;
    assert_eq!(invalid.0, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.1["reason"], "INVALID_RESET_TOKEN");
    assert_eq!(
        post(&app, RESET, reset(&another, &token, NEW)).await,
        invalid
    );
    assert_eq!(post(&gates, RESET, valid.clone()).await, invalid);
    assert_eq!(
        post(&app, RESET, reset(&email, &token, "short")).await.0,
        StatusCode::BAD_REQUEST
    );
    let (a, b) = tokio::join!(
        post(&app, RESET, valid.clone()),
        post(&app, RESET, valid.clone())
    );
    let (win, lose) = if a.0.is_success() { (a, b) } else { (b, a) };
    assert_eq!(win.0, StatusCode::OK);
    assert_eq!(
        win.1["data"]["message"],
        "Your password has been reset successfully. You can now log in with your new password."
    );
    assert_eq!(lose, invalid);
    for _ in 0..5 {
        assert_eq!(post(&app, RESET, valid.clone()).await, invalid);
    }
    assert_eq!(
        post(&app, RESET, valid).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let old_me = panel_router_request(
        app.clone(),
        axum::http::Method::GET,
        "/api/v1/auth/me",
        access,
        "",
    )
    .await;
    assert_eq!(old_me.0, StatusCode::UNAUTHORIZED);
    assert_eq!(old_me.1["code"], "TOKEN_REVOKED");
    assert_eq!(
        post(
            &app,
            "/api/v1/auth/refresh",
            json!({"refresh_token":refresh})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        f.db.query_one(
            "SELECT revoked_at IS NOT NULL FROM public.mcp_oauth_grants WHERE user_id=$1",
            &[&id]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    assert_eq!(login(OLD).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(login(NEW).await.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL and serial settings access"]
async fn self_recovery_non_enumerating_single_use_reset_and_revocation() {
    let mut f = Fixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let settings = [
        ("smtp_host", "127.0.0.1"),
        ("smtp_port", port.as_str()),
        ("smtp_username", ""),
        ("smtp_password", ""),
        ("smtp_from", "sender@example.invalid"),
        ("smtp_use_tls", "false"),
        ("frontend_url", "http://127.0.0.1:8080/"),
        ("backend_mode_enabled", "false"),
        ("session_binding_enabled", "false"),
        ("turnstile_enabled", "false"),
        ("tencent_captcha_enabled", "false"),
        ("aliyun_captcha_enabled", "false"),
        ("email_verify_enabled", "false"),
        ("password_reset_enabled", "true"),
        ("totp_enabled", "false"),
    ];
    let keys: Vec<_> = settings.iter().map(|(k, _)| *k).collect();
    f.db.execute("CREATE TEMP TABLE before_recovery AS SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)", &[&keys]).await.unwrap();
    let result = AssertUnwindSafe(async {
        for (key, value) in settings {
            set(&f, key, value).await;
        }
        exercise(&mut f, &listener).await;
    })
    .catch_unwind()
    .await;
    f.db.execute(
        "DELETE FROM public.mcp_oauth_grants WHERE user_id=ANY($1)",
        &[&f.users],
    )
    .await
    .unwrap();
    f.cleanup().await;
    f.db.execute("DELETE FROM public.settings s WHERE s.key=ANY($1) AND NOT EXISTS (SELECT 1 FROM before_recovery b WHERE b.key=s.key)", &[&keys]).await.unwrap();
    f.db.execute("UPDATE public.settings s SET value=b.value,updated_at=b.updated_at FROM before_recovery b WHERE b.key=s.key", &[]).await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
