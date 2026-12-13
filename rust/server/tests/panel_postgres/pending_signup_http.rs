//! Mock callback -> loopback mailbox -> pending creation -> authenticated API.
use super::*;

struct Flow {
    b: Binding,
    jar: Jar,
    raw: String,
    email: String,
    invitation: String,
    code: Zeroizing<String>,
}
impl Flow {
    async fn start(mock: &Mock, enabled: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let capture = listener.local_addr().unwrap();
        let mut cfg = config(mock);
        cfg.linuxdo_connect.local_login_fixture = true;
        cfg.linuxdo_connect.local_signup_fixture = enabled;
        cfg.linuxdo_connect.local_mail_capture = Some(capture);
        let (mut b, jar, q) = configured_login(cfg).await;
        b.listener = listener;
        b.set("smtp_port", &capture.port().to_string()).await;
        for key in [VERIFY, OPEN, INVITE, "session_binding_enabled"] {
            b.set(key, "true").await;
        }
        b.set("turnstile_enabled", "false").await;
        let (b, _, raw) = handoff(b, &jar, &q).await;
        let email = format!("{}-58@example.invalid", b.f.prefix);
        let invitation = seed(&b, "invitation", "unused", false).await;
        let code = deliver_to(&b, &raw, &email).await;
        Self {
            b,
            jar,
            raw,
            email,
            invitation,
            code,
        }
    }
    async fn register(&self) -> Reply {
        let body = Zeroizing::new(
            json!({"email":self.email.to_ascii_uppercase(),"password":"  fixture-only  ",
            "verify_code":self.code.as_str(),"invitation_code":self.invitation,
            "adopt_display_name":true,"adopt_avatar":false,"target_user_id":self.b.id})
            .to_string(),
        );
        submit(&self.b.app, CREATE, &self.raw, &body).await
    }
    async fn persisted(&self) -> bool {
        self.b.f.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM public.users u
             JOIN public.redeem_codes c ON c.used_by=u.id AND c.code=$1 AND c.status='used'
             JOIN public.auth_identities i ON i.user_id=u.id AND i.provider_type='linuxdo'
             JOIN public.identity_adoption_decisions d ON d.identity_id=i.id
             JOIN public.pending_auth_sessions s ON s.id=d.pending_auth_session_id
             JOIN public.user_affiliates a ON a.user_id=u.id
             WHERE s.browser_session_key=$2 AND s.consumed_at IS NOT NULL AND u.email=$3
             AND u.signup_source='linuxdo' AND i.provider_subject='A-1_x' AND u.username='linuxdo_A-1_x'
             AND d.adopt_display_name AND NOT d.adopt_avatar AND u.last_login_at IS NOT NULL)",
            &[&self.invitation,&self.jar[BROWSER],&self.email],
        ).await.unwrap().get(0)
    }
    async fn usable(&self, r: &Reply) -> bool {
        let pair = data(r);
        let Some(token) = pair["access_token"].as_str() else {
            return false;
        };
        let app = &self.b.app;
        let me =
            crate::router_json_request(app.clone(), "GET", "/api/v1/auth/me", token, json!({}))
                .await;
        let rotated = crate::router_json_request(
            app.clone(),
            "POST",
            "/api/v1/auth/refresh",
            "",
            json!({"refresh_token":pair["refresh_token"]}),
        )
        .await;
        me.0 == StatusCode::OK
            && me.1["data"]["email"] == self.email
            && me.1["data"]["id"] != self.b.id
            && rotated.0 == StatusCode::OK
            && rotated.1["data"]["refresh_token"].is_string()
            && rotated.1["data"]["refresh_token"] != pair["refresh_token"]
    }
    async fn finish(mut self) {
        let db = &self.b.f.db;
        db.execute(
            "DELETE FROM public.redeem_codes WHERE code=$1",
            &[&self.invitation],
        )
        .await
        .unwrap();
        db.execute(
            "DELETE FROM public.identity_adoption_decisions d USING public.pending_auth_sessions s
            WHERE d.pending_auth_session_id=s.id AND s.browser_session_key=$1",
            &[&self.jar[BROWSER]],
        )
        .await
        .unwrap();
        if let Some(row) = db
            .query_opt("SELECT id FROM public.users WHERE email=$1", &[&self.email])
            .await
            .unwrap()
        {
            self.b.f.users.push(row.get(0));
        }
        clean(self.b, &self.jar).await;
    }
}
fn pair(r: &Reply) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(LOCATION));
    cleared(r);
    let v = data(r);
    assert!(v.as_object().is_some_and(|m| m.len() == 4));
    assert!(
        v["access_token"]
            .as_str()
            .is_some_and(|t| t.split('.').count() == 3)
    );
    assert!(
        v["refresh_token"]
            .as_str()
            .is_some_and(|t| t.starts_with("rt_") && t.len() == 67)
    );
    assert!(v["token_type"] == "Bearer" && v["expires_in"] == 86400);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn pending_signup_returns_raw_pair_and_consumes_invitation_and_session() {
    let mock = Mock::new().await;
    let f = Flow::start(&mock, true).await;
    let first = f.register().await;
    let usable = f.usable(&first).await;
    let replay = f.register().await;
    let persisted = f.persisted().await;
    f.finish().await;
    pair(&first);
    assert!(usable, "access and refresh must work");
    assert!(persisted, "new owner and invitation");
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    cleared(&replay);
    assert!(data(&replay)["reason"] == "PENDING_AUTH_SESSION_CONSUMED");
    assert_eq!(mock.log.lock().unwrap().len(), 2);
}

#[test]
fn runtime_configuration_cannot_enable_signup() {
    assert!(!crate::panel_config().linuxdo_connect.local_signup_fixture);
    let value = json!({"linuxdo_connect":{"local_signup_fixture":true}});
    assert!(crate::RuntimeConfig::from_json(value.to_string().as_bytes()).is_err());
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn signup_requires_login_and_pinned_capture() {
    let mock = Mock::new().await;
    let mut cfg = config(&mock);
    cfg.linuxdo_connect.local_signup_fixture = true;
    cfg.linuxdo_connect.local_login_fixture = true;
    let no_mail = cfg.validate().is_err();
    cfg.linuxdo_connect.local_mail_capture = Some("127.0.0.1:2525".parse().unwrap());
    assert!(cfg.validate().is_ok());
    cfg.linuxdo_connect.local_login_fixture = false;
    let no_login = cfg.validate().is_err();
    assert!(
        no_mail && no_login,
        "signup must require both test capabilities"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn login_and_mail_alone_leave_valid_proof_and_invitation_unspent() {
    let mock = Mock::new().await;
    let f = Flow::start(&mock, false).await;
    let first = f.register().await;
    let second = f.register().await;
    let intact = unused(&f.b, &f.invitation).await && !f.persisted().await;
    f.finish().await;
    for r in [first, second] {
        preserved(&r, 501, UNSUPPORTED);
    }
    assert!(intact);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn hash_rejection_allows_retry_with_the_same_delivered_proof() {
    let mock = Mock::new().await;
    let f = Flow::start(&mock, true).await;
    let body = Zeroizing::new(
        json!({"email":f.email,"password":"界".repeat(25),
        "verify_code":f.code.as_str(),"invitation_code":f.invitation})
        .to_string(),
    );
    let failure = submit(&f.b.app, CREATE, &f.raw, &body).await;
    let intact = unused(&f.b, &f.invitation).await && !f.persisted().await;
    let retry = f.register().await;
    let saved = f.persisted().await;
    f.finish().await;
    assert_eq!(failure.status, StatusCode::BAD_REQUEST);
    assert!(
        !failure.headers.contains_key(SET_COOKIE) && failure.headers["cache-control"] == "no-store"
    );
    assert!(intact && saved);
    pair(&retry);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn competing_http_submissions_only_publish_once() {
    let mock = Mock::new().await;
    let f = Flow::start(&mock, true).await;
    let (a, b) = tokio::join!(f.register(), f.register());
    let (winner, loser) = if a.status == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    let saved = f.persisted().await;
    let usable = f.usable(&winner).await;
    f.finish().await;
    pair(&winner);
    assert!(saved && usable);
    assert_ne!(loser.status, StatusCode::OK);
    assert!(
        data(&loser).get("access_token").is_none() && data(&loser).get("refresh_token").is_none()
    );
    assert_eq!(loser.headers["cache-control"], "no-store");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn final_wait_honors_registration_closure_and_releases_both_codes() {
    let mock = Mock::new().await;
    let f = Flow::start(&mock, true).await;
    let db = &f.b.f.db;
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    // A plain policy read sees the previous value. Only the last FOR SHARE
    // blocks, with the user, invitation and token reservation already staged.
    db.query_one(
        "SELECT id FROM public.settings WHERE key=$1 FOR UPDATE",
        &[&OPEN],
    )
    .await
    .unwrap();
    let (observed, first) = {
        let request = f.register();
        tokio::pin!(request);
        let blocked = async {
            loop {
                let waiter: bool = db
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks l WHERE NOT l.granted
                     AND pg_backend_pid()=ANY(pg_blocking_pids(l.pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiter {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
        };
        let (observed, early) = tokio::select! {
            result=&mut request=>(false,Some(result)),
            seen=timeout(Duration::from_secs(5),blocked)=>(seen.is_ok(),None),
        };
        if observed {
            f.b.set(OPEN, "false").await;
        }
        db.batch_execute("COMMIT").await.unwrap();
        (
            observed,
            match early {
                Some(reply) => reply,
                None => request.await,
            },
        )
    };
    let absent: bool = db
        .query_one(
            "SELECT NOT EXISTS(SELECT 1 FROM public.users WHERE email=$1)",
            &[&f.email],
        )
        .await
        .unwrap()
        .get(0);
    let intact = unused(&f.b, &f.invitation).await && absent;
    f.b.set(OPEN, "true").await;
    let retry = f.register().await;
    let saved = f.persisted().await;
    f.finish().await;
    assert!(observed && intact && saved);
    pair(&retry);
    preserved(&first, 403, "REGISTRATION_DISABLED");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn capture_only_address_is_not_eligible_for_password_work() {
    let mock = Mock::new().await;
    let f = Flow::start(&mock, true).await;
    let code = deliver_to(&f.b, &f.raw, NEW).await;
    let body = Zeroizing::new(
        json!({"email":NEW,"password":"x".repeat(73),
        "verify_code":code.as_str(),"invitation_code":f.invitation})
        .to_string(),
    );
    let result = submit(&f.b.app, CREATE, &f.raw, &body).await;
    let intact = unused(&f.b, &f.invitation).await;
    f.finish().await;
    assert!(intact);
    preserved(&result, 501, UNSUPPORTED);
}
