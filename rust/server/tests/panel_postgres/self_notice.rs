//! Synthetic HTTP fixtures; run serially with the other settings writers.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::FutureExt;
use ring::hmac;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio::net::TcpListener;

const SEND: &str = "/api/v1/user/notify-email/send-code";
const VERIFY: &str = "/api/v1/user/notify-email/verify";
const TOGGLE: &str = "/api/v1/user/notify-email/toggle";
const REMOVE: &str = "/api/v1/user/notify-email";
const OPT_OUT: &str = "/api/v1/settings/email-unsubscribe";
const OPT_KEY: &str = "notification_email_unsubscribe_secret";
const TEST_KEY: &str = "synthetic-notice-only-not-for-production";

async fn exercise(f: &mut Fixture, listener: &TcpListener, preference: &str) {
    let (id, email, version) = f.user("user").await;
    let owner = signed_token(id, &email, "user", version);
    let (other, mail, version) = f.user("user").await;
    let stranger = signed_token(other, &mail, "user", version);
    let mut cfg = panel_config();
    cfg.panel.as_mut().unwrap().local_mail_capture = Some(listener.local_addr().unwrap());
    let app = application(cfg).unwrap();
    let request = |method: &'static str, path: &str, token: &str, body| {
        let app = app.clone();
        let token = token.to_owned();
        let path = path.to_owned();
        async move { router_json_request(app, method, &path, &token, body).await }
    };
    let address = "Notice@example.invalid";
    let target = json!({"email":address});
    for (method, path) in [
        ("POST", SEND),
        ("POST", VERIFY),
        ("PUT", TOGGLE),
        ("DELETE", REMOVE),
    ] {
        assert_eq!(
            request(method, path, "", target.clone()).await.0,
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }
    assert_eq!(
        request("POST", SEND, &owner, json!({"email":"bad"}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let send = |address: &'static str| request("POST", SEND, &owner, json!({"email":address}));
    let capture = |address: &'static str| async move {
        let (recipient, code) =
            tokio::time::timeout(Duration::from_secs(5), capture_verification_mail(listener))
                .await
                .unwrap();
        assert!(recipient.eq_ignore_ascii_case(&format!("<{address}>")));
        assert_eq!(code.len(), 6);
        code
    };
    // A settings row alone cannot opt another router into delivering mail.
    let unpinned = application(panel_config()).unwrap();
    let attempt = router_json_request(unpinned, "POST", SEND, &owner, target.clone());
    tokio::select! {
        biased;
        incoming=listener.accept()=> {drop(incoming);panic!("unpinned mail delivery");},
        result=attempt=>assert_ne!(result.0,StatusCode::OK),
    }
    let ((status, body), code) = tokio::join!(send(address), capture(address));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["data"],
        json!({"message":"Verification code sent successfully"})
    );
    let (status, body) = send("notice@example.invalid").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["reason"], "VERIFY_CODE_TOO_FREQUENT");
    let proof = json!({"email":address,"code":code});
    let foreign = application(panel_config()).unwrap();
    assert_eq!(
        router_json_request(foreign, "POST", VERIFY, &owner, proof.clone())
            .await
            .1["reason"],
        "INVALID_VERIFY_CODE"
    );
    assert_eq!(
        request("POST", VERIFY, &stranger, proof.clone()).await.1["reason"],
        "INVALID_VERIFY_CODE"
    );
    let (status, body) = request("POST", VERIFY, &owner, proof.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["id"], id);
    assert_eq!(
        body["data"]["balance_notify_extra_emails"],
        json!([{"email":address,"verified":true,"disabled":false}])
    );
    assert_eq!(
        request("POST", VERIFY, &owner, proof).await.1["reason"],
        "INVALID_VERIFY_CODE"
    );
    let disable = json!({"email":"notice@example.invalid","disabled":true});
    assert_eq!(
        request("PUT", TOGGLE, &stranger, disable.clone()).await.1["reason"],
        "EMAIL_NOT_FOUND"
    );
    let (status, body) = request("PUT", TOGGLE, &owner, disable).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["data"]["balance_notify_extra_emails"][0],
        json!({"email":address,"disabled":true,"verified":true})
    );
    let (status, body) = request("DELETE", REMOVE, &owner, target.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["balance_notify_extra_emails"].is_null());
    assert_eq!(
        request("DELETE", REMOVE, &owner, target).await.1["reason"],
        "EMAIL_NOT_FOUND"
    );

    f.db.execute(
        "UPDATE public.users SET balance_notify_extra_emails=$2 WHERE id=$1",
        &[
            &id,
            &r#"["a@example.invalid","b@example.invalid","c@example.invalid"]"#,
        ],
    )
    .await
    .unwrap();
    for address in [
        "a@example.invalid",
        "d@example.invalid",
        "e@example.invalid",
        "f@example.invalid",
    ] {
        let ((status, _), code) = tokio::join!(send(address), capture(address));
        assert_eq!(status, StatusCode::OK);
        let verify =
            |code: &str| request("POST", VERIFY, &owner, json!({"email":address,"code":code}));
        match address.as_bytes()[0] {
            b'a' => {
                let body = verify(&code).await.1;
                let entries = body["data"]["balance_notify_extra_emails"]
                    .as_array()
                    .unwrap();
                assert_eq!(entries.len(), 3);
                assert_eq!(entries[0]["verified"], true);
                assert_eq!(entries[1]["verified"], false);
            }
            b'd' => assert_eq!(verify(&code).await.1["reason"], "TOO_MANY_NOTIFY_EMAILS"),
            b'e' => {
                let wrong = if code == "000000" { "111111" } else { "000000" };
                for _ in 0..4 {
                    assert_eq!(verify(wrong).await.1["reason"], "INVALID_VERIFY_CODE");
                }
                assert_eq!(verify(wrong).await.1["reason"], "VERIFY_CODE_MAX_ATTEMPTS");
                assert_eq!(verify(&code).await.0, StatusCode::TOO_MANY_REQUESTS);
            }
            _ => {}
        }
    }
    assert_eq!(
        send("g@example.invalid").await.1["reason"],
        "NOTIFY_CODE_USER_RATE_LIMIT"
    );

    let signed = |event: &str, exp: i64| {
        let payload = URL_SAFE_NO_PAD.encode(
            json!({"exp":exp,"event":event,"email":format!("{}&test@example.invalid",f.prefix)})
                .to_string(),
        );
        let key = hmac::Key::new(hmac::HMAC_SHA256, TEST_KEY.as_bytes());
        let mac = URL_SAFE_NO_PAD.encode(hmac::sign(&key, payload.as_bytes()).as_ref());
        format!("{OPT_OUT}?token={payload}.{mac}")
    };
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 600;
    let valid = signed("balance.low", expires);
    for path in [
        OPT_OUT.to_owned(),
        format!("{valid}x"),
        signed("balance.low", 1),
        signed("auth.verify_code", expires),
    ] {
        assert_eq!(
            request("GET", &path, "", json!(null)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert!(
        f.db.query_opt("SELECT 1 FROM public.settings WHERE key=$1", &[&preference])
            .await
            .unwrap()
            .is_none()
    );
    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(&valid).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["content-type"],
            "text/html; charset=utf-8"
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&bytes).unwrap();
        assert!(
            html.contains("&amp;test@example.invalid</strong> from <strong>balance.low</strong>")
        );
    }
    assert_eq!(
        f.db.query_one(
            "SELECT value FROM public.settings WHERE key=$1",
            &[&preference]
        )
        .await
        .unwrap()
        .get::<_, String>(0),
        "unsubscribed"
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL and serial settings access"]
async fn self_notice_owner_codes_mutations_and_signed_unsubscribe() {
    let mut f = Fixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let digest = Sha256::digest(format!("balance.low\0{}&test@example.invalid", f.prefix));
    let preference = format!("notification_email_preference:v2:{digest:x}");
    let settings = [
        ("smtp_host", "127.0.0.1"),
        ("smtp_port", port.as_str()),
        ("smtp_username", ""),
        ("smtp_password", ""),
        ("smtp_from", "sender@example.invalid"),
        ("smtp_use_tls", "false"),
        ("backend_mode_enabled", "false"),
        ("session_binding_enabled", "false"),
        (OPT_KEY, TEST_KEY),
    ];
    let keys: Vec<_> = settings
        .iter()
        .map(|(key, _)| *key)
        .chain([preference.as_str()])
        .collect();
    // Save in a connection-local table, never copy credentials out of the disposable DB.
    f.db.execute("CREATE TEMP TABLE before_notice AS SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)", &[&keys]).await.unwrap();
    let result = AssertUnwindSafe(async {
        for (key,value) in settings {
            f.db.execute("INSERT INTO public.settings(key,value) VALUES ($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&key,&value]).await.unwrap();
        }
        exercise(&mut f, &listener, &preference).await;
    }).catch_unwind().await;
    f.cleanup().await;
    f.db.execute("DELETE FROM public.settings s WHERE s.key=ANY($1) AND NOT EXISTS (SELECT 1 FROM before_notice b WHERE b.key=s.key)", &[&keys]).await.unwrap();
    f.db.execute("UPDATE public.settings s SET value=b.value,updated_at=b.updated_at FROM before_notice b WHERE b.key=s.key", &[]).await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
