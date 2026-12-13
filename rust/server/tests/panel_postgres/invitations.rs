//! Invitation and registration quota contracts against the original database schema.
use super::{Fixture, StatusCode, SystemTime, application, panel_config, router_json_request};
use serde_json::{Value, json};

const SETTINGS: &[(&str, &str)] = &[
    ("backend_mode_enabled", "false"),
    ("registration_enabled", "true"),
    ("invitation_code_enabled", "true"),
    ("email_verify_enabled", "false"),
    ("turnstile_enabled", "false"),
    ("tencent_captcha_enabled", "false"),
    ("aliyun_captcha_enabled", "false"),
    ("registration_email_blacklist", "[]"),
    ("registration_email_suffix_whitelist", "[]"),
    ("registration_email_domain_quota_enabled", "false"),
    ("promo_code_enabled", "true"),
    ("affiliate_enabled", "false"),
    ("default_subscriptions", "[]"),
    ("default_platform_quotas", "{}"),
    ("default_balance", "2.25"),
    ("auth_source_default_email_grant_on_signup", "false"),
    ("auth_source_default_email_subscriptions", "[]"),
    ("auth_source_default_email_platform_quotas", "{}"),
];

#[path = "signup_affiliates.rs"]
mod signup_affiliates;
#[path = "signup_platform_quotas.rs"]
mod signup_platform_quotas;
#[path = "signup_promos.rs"]
mod signup_promos;
#[path = "signup_subscriptions.rs"]
mod signup_subscriptions;

struct Invitations {
    f: Fixture,
    before: Vec<tokio_postgres::Row>,
    codes: Vec<String>,
}

impl Invitations {
    async fn new() -> Self {
        let f = Fixture::new().await;
        let keys: Vec<_> = SETTINGS.iter().map(|(key, _)| *key).collect();
        let before =
            f.db.query(
                "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
                &[&keys],
            )
            .await
            .unwrap();
        let mut codes = Vec::new();
        for (kind, status, expired) in [
            ("invitation", "unused", false),
            ("balance", "unused", false),
            ("invitation", "unused", true),
            ("invitation", "expired", false),
            ("invitation", "unused", false),
        ] {
            let row = f.db.query_one(
                "INSERT INTO public.redeem_codes(code,type,value,status,expires_at)
                 VALUES (md5($1::text),$2,99,$3,CASE WHEN $4 THEN now()-interval '1 day' END) RETURNING code",
                &[&format!("{}-{}", f.prefix, codes.len()), &kind, &status, &expired],
            ).await.unwrap();
            codes.push(row.get(0));
        }
        let fixture = Self { f, before, codes };
        for &(key, value) in SETTINGS {
            fixture.set(key, value).await;
        }
        fixture
    }

    async fn set(&self, key: &str, value: &str) {
        assert!(SETTINGS.iter().any(|entry| entry.0 == key));
        self.f
            .db
            .execute(
                "INSERT INTO public.settings(key,value) VALUES($1,$2)
             ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                &[&key, &value],
            )
            .await
            .unwrap();
    }

    async fn unclaimed(&self) -> bool {
        self.f
            .db
            .query_one(
                "SELECT status='unused' AND used_by IS NULL AND used_at IS NULL
             FROM public.redeem_codes WHERE code=$1",
                &[&self.codes[0]],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn finish(mut self) {
        let keys: Vec<_> = SETTINGS.iter().map(|(key, _)| *key).collect();
        let tx = self.f.db.transaction().await.unwrap();
        tx.execute(
            "DELETE FROM public.redeem_codes WHERE code=ANY($1)",
            &[&self.codes],
        )
        .await
        .unwrap();
        tx.execute("DELETE FROM public.settings WHERE key=ANY($1)", &[&keys])
            .await
            .unwrap();
        for setting in self.before {
            let key: &str = setting.get(0);
            let value: &str = setting.get(1);
            let updated_at: SystemTime = setting.get(2);
            tx.execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
                &[&key, &value, &updated_at],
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
async fn validation_is_read_only_and_uses_the_go_status_contract() {
    let fixture = Invitations::new().await;
    let router = application(panel_config()).unwrap();
    let validate = |data| {
        router_json_request(
            router.clone(),
            "POST",
            "/api/v1/auth/validate-invitation-code",
            "",
            data,
        )
    };
    fixture.set("backend_mode_enabled", "true").await;
    let backend = validate(Value::Null).await;
    fixture.set("backend_mode_enabled", "false").await;
    fixture.set("invitation_code_enabled", "false").await;
    let disabled = validate(Value::Null).await;
    fixture.set("invitation_code_enabled", "true").await;
    let empty = validate(json!({"code":""})).await;
    let missing = validate(json!({"code":format!(" {}",fixture.codes[0])})).await;
    let wrong_type = validate(json!({"code":fixture.codes[1]})).await;
    let expired_status = validate(json!({"code":fixture.codes[3]})).await;
    // Go validation checks status only; the registration service also checks expires_at.
    let expired_date = validate(json!({"code":fixture.codes[2]})).await;
    let mut successes = Vec::new();
    for _ in 0..4 {
        successes.push(validate(json!({"code":fixture.codes[0]})).await);
    }
    let throttled = validate(json!({"code":fixture.codes[0]})).await;
    let untouched = fixture.unclaimed().await;
    fixture.finish().await;
    assert_eq!(disabled.0, StatusCode::OK);
    assert_eq!(backend.0, StatusCode::FORBIDDEN);
    assert_eq!(empty.0, StatusCode::BAD_REQUEST);
    for (response, reason) in [
        (disabled, "INVITATION_CODE_DISABLED"),
        (missing, "INVITATION_CODE_NOT_FOUND"),
        (wrong_type, "INVITATION_CODE_INVALID"),
        (expired_status, "INVITATION_CODE_USED"),
    ] {
        assert_eq!(response.0, StatusCode::OK);
        assert_eq!(
            response.1["data"],
            json!({"valid":false,"error_code":reason})
        );
    }
    successes.push(expired_date);
    for result in successes {
        assert_eq!(result.0, StatusCode::OK);
        assert_eq!(
            result.1,
            json!({"code":0,"message":"success","data":{"valid":true}})
        );
    }
    assert_eq!(throttled.0, StatusCode::TOO_MANY_REQUESTS);
    assert!(untouched);
}

async fn register(router: &axum::Router, email: &str, code: &str) -> (StatusCode, Value) {
    router_json_request(
        router.clone(),
        "POST",
        "/api/v1/auth/register",
        "",
        json!({
            "email":email,"password":"synthetic-invitation-password","invitation_code":code
        }),
    )
    .await
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn stale_preflight_rolls_back_the_insert_and_disabled_invites_are_ignored() {
    use sub2api_store::registration::{InvitationStatus, PasswordRegistration, RegistrationError};

    let mut fixture = Invitations::new().await;
    let code = &fixture.codes[0];
    let emails =
        ["ordinary", "stale"].map(|name| format!("{}-{name}@example.invalid", fixture.f.prefix));
    fixture.set("invitation_code_enabled", "false").await;
    let router = application(panel_config()).unwrap();
    let ordinary = register(&router, &emails[0], code).await;
    fixture.set("invitation_code_enabled", "true").await;
    let store = super::LocalStore::new_local(super::pg(), super::StoreLimits::default()).unwrap();
    // Force the write path to see a formerly valid invitation without relying on
    // the relative completion times of two password hashes.
    let status = store.invitation_status(code).await.unwrap();
    fixture
        .f
        .db
        .execute(
            "UPDATE public.redeem_codes SET expires_at=now()-interval '1 second' WHERE code=$1",
            &[code],
        )
        .await
        .unwrap();
    let rejected = if let InvitationStatus::Available(invitation) = status {
        matches!(
            store
                .create_password_account(PasswordRegistration {
                    invitation: Some(invitation),
                    promo_code: None,
                    affiliate_code: None,
                    domain_quota: None,
                    email: &emails[1],
                    password_hash: &"x".repeat(60),
                    balance: "0",
                    concurrency: 1,
                    rpm_limit: 0,
                    settings: &[("invitation_code_enabled", Some("true"))],
                })
                .await,
            Err(RegistrationError::InvalidInvitation)
        )
    } else {
        false
    };
    let rows = fixture
        .f
        .db
        .query(
            "SELECT id,email FROM public.users WHERE email=ANY($1)",
            &[&&emails[..]],
        )
        .await
        .unwrap();
    fixture
        .f
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    let untouched = fixture.unclaimed().await;
    fixture.finish().await;
    assert_eq!(ordinary.0, StatusCode::OK);
    assert!(rejected);
    assert!(untouched);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, &str>(1), emails[0]);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn domain_quota_serializes_sibling_subdomains_before_spending_invitations() {
    let mut fixture = Invitations::new().await;
    let apex = format!("{}.co.uk", fixture.f.prefix);
    let emails = [
        format!("one@a.{apex}"),
        format!("two@b.{apex}"),
        format!("three@{apex}"),
    ];
    let codes = [&fixture.codes[0], &fixture.codes[4]];
    let first = application(panel_config()).unwrap();
    let second = application(panel_config()).unwrap();
    fixture
        .set(
            "registration_email_suffix_whitelist",
            r#"["Allowed.Invalid","@allowed.invalid","*.school.invalid"]"#,
        )
        .await;
    let strict = register(&first, &emails[0], codes[0]).await;
    fixture
        .set("registration_email_domain_quota_enabled", "true")
        .await;
    let (a, b) = tokio::join!(
        register(&first, &emails[0], codes[0]),
        register(&second, &emails[1], codes[1])
    );
    let (winner, loser, idx) = if a.0 == StatusCode::OK {
        (a, b, 0)
    } else {
        (b, a, 1)
    };
    let before = fixture.f.db.query(
        "SELECT u.email,r.code FROM public.users u LEFT JOIN public.redeem_codes r ON r.used_by=u.id
         WHERE u.email=ANY($1)", &[&&emails[..]],
    ).await.unwrap();
    let send = router_json_request(
        second.clone(),
        "POST",
        "/api/v1/auth/send-verify-code",
        "",
        json!({"email":emails[2]}),
    )
    .await;
    let duplicate = register(&second, &emails[idx], codes[1 - idx]).await;
    let root = register(&second, &emails[2], codes[1 - idx]).await;
    // Matching wildcard includes the base itself. The losing invitation must still work.
    fixture
        .set(
            "registration_email_suffix_whitelist",
            &json!([format!("*.{apex}")]).to_string(),
        )
        .await;
    let retry = register(&second, &emails[2], codes[1 - idx]).await;
    let rows = fixture
        .f
        .db
        .query(
            "SELECT id FROM public.users WHERE email=ANY($1)",
            &[&&emails[..]],
        )
        .await
        .unwrap();
    fixture
        .f
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    let winning_code = codes[idx].to_owned();
    fixture.finish().await;
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(strict.1["reason"], "EMAIL_SUFFIX_NOT_ALLOWED");
    assert_eq!(
        strict.1["metadata"],
        json!({"allowed_suffixes":"@allowed.invalid,*.school.invalid","allowed_suffix_count":"2"})
    );
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].get::<_, &str>(0), emails[idx]);
    assert_eq!(before[0].get::<_, &str>(1), winning_code);
    for rejected in [loser, root, send] {
        assert_eq!(rejected.0, StatusCode::BAD_REQUEST);
        assert_eq!(rejected.1["reason"], "EMAIL_DOMAIN_REGISTRATION_LIMIT");
    }
    assert_eq!(duplicate.1["reason"], "EMAIL_EXISTS");
    assert_eq!(retry.0, StatusCode::OK);
    assert_eq!(rows.len(), 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn domain_quota_matches_live_apex_and_ignores_deleted_and_private_siblings() {
    let mut fixture = Invitations::new().await;
    let router = application(panel_config()).unwrap();
    let apex = format!("{}.github.io", fixture.f.prefix);
    let sibling = format!("alt-{}.github.io", fixture.f.prefix);
    let (old_id, _, _) = fixture.f.user("user").await;
    fixture
        .f
        .db
        .execute(
            "UPDATE public.users SET email=$2 WHERE id=$1",
            &[&old_id, &format!("prior@{}.", apex.to_uppercase())],
        )
        .await
        .unwrap();
    fixture.set("invitation_code_enabled", "false").await;
    fixture
        .set(
            "registration_email_suffix_whitelist",
            r#"["@elsewhere.invalid"]"#,
        )
        .await;
    fixture
        .set("registration_email_domain_quota_enabled", "true")
        .await;
    let emails = [format!("a@child.{apex}"), format!("b@child.{sibling}")];
    let blocked = register(&router, &emails[0], "").await;
    let independent = register(&router, &emails[1], "").await;
    fixture
        .f
        .db
        .execute(
            "UPDATE public.users SET deleted_at=now() WHERE id=$1",
            &[&old_id],
        )
        .await
        .unwrap();
    let retry = register(&router, &emails[0], "").await;
    let rows = fixture
        .f
        .db
        .query(
            "SELECT id FROM public.users WHERE email=ANY($1)",
            &[&&emails[..]],
        )
        .await
        .unwrap();
    fixture
        .f
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    fixture.finish().await;
    assert_eq!(blocked.0, StatusCode::BAD_REQUEST);
    assert_eq!(blocked.1["reason"], "EMAIL_DOMAIN_REGISTRATION_LIMIT");
    assert_eq!(independent.0, StatusCode::OK);
    assert_eq!(retry.0, StatusCode::OK);
    assert_eq!(rows.len(), 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn one_invitation_can_create_only_one_user_across_instances() {
    let mut fixture = Invitations::new().await;
    let (_, existing, _) = fixture.f.user("user").await;
    let first = application(panel_config()).unwrap();
    let second = application(panel_config()).unwrap();
    let emails = ["first", "second", "rejected"]
        .map(|name| format!("{}-{name}@example.invalid", fixture.f.prefix));
    let code = &fixture.codes[0];
    fixture.set("email_verify_enabled", "true").await;
    let expired = register(&first, &emails[2], &fixture.codes[2]).await;
    let wrong_type = register(&first, &emails[2], &fixture.codes[1]).await;
    let needs_email = register(&first, &emails[2], code).await;
    fixture.set("email_verify_enabled", "false").await;
    let duplicate = register(&first, &existing, code).await;
    let (a, b) = tokio::join!(
        register(&first, &emails[0], code),
        register(&second, &emails[1], code)
    );
    let (winner, loser) = if a.0 == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    let replay = register(&second, &emails[2], code).await;
    let used = router_json_request(
        second,
        "POST",
        "/api/v1/auth/validate-invitation-code",
        "",
        json!({"code":code}),
    )
    .await;
    let rows = fixture
        .f
        .db
        .query(
            "SELECT id,email FROM public.users WHERE email=ANY($1)",
            &[&&emails[..]],
        )
        .await
        .unwrap();
    fixture
        .f
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    let claim = fixture
        .f
        .db
        .query_one(
            "SELECT status,used_by,used_at IS NOT NULL FROM public.redeem_codes WHERE code=$1",
            &[code],
        )
        .await
        .unwrap();
    fixture.finish().await;
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(needs_email.1["reason"], "EMAIL_VERIFY_REQUIRED");
    assert_eq!(duplicate.1["reason"], "EMAIL_EXISTS");
    for result in [expired, wrong_type, loser, replay] {
        assert_eq!(result.0, StatusCode::BAD_REQUEST);
        assert_eq!(result.1["reason"], "INVITATION_CODE_INVALID");
        assert!(result.1.get("data").is_none());
    }
    assert_eq!(rows.len(), 1);
    assert_eq!(winner.1["data"]["user"]["email"], rows[0].get::<_, &str>(1));
    assert_eq!(winner.1["data"]["user"]["balance"], 2.25);
    assert_eq!(claim.get::<_, &str>(0), "used");
    assert_eq!(claim.get::<_, Option<i64>>(1), Some(rows[0].get(0)));
    assert!(claim.get::<_, bool>(2));
    assert_eq!(
        used.1["data"],
        json!({"valid":false,"error_code":"INVITATION_CODE_USED"})
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn registration_closed_during_invitation_wait_rolls_back_user_and_claim() {
    let mut fixture = Invitations::new().await;
    let router = application(panel_config()).unwrap();
    let email = format!("{}-late-policy@example.invalid", fixture.f.prefix);
    let code = &fixture.codes[0];
    let db = &fixture.f.db;
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    db.query_one(
        "SELECT id FROM public.redeem_codes WHERE code=$1 FOR UPDATE",
        &[code],
    )
    .await
    .unwrap();
    // Reads still see open registration until the blocked claim resumes.
    fixture.set("registration_enabled", "false").await;
    let (response, blocked) = {
        let request = register(&router, &email, code);
        tokio::pin!(request);
        let wait = tokio::time::timeout(std::time::Duration::from_secs(8), async {
            loop {
                let waiting: bool = db
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted
                       AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        });
        let (early, blocked) = tokio::select! {
            reply=&mut request=>(Some(reply),false),
            result=wait=>(None,result.is_ok()),
        };
        db.batch_execute("COMMIT").await.unwrap();
        (
            match early {
                Some(r) => r,
                None => request.await,
            },
            blocked,
        )
    };
    let rows = db
        .query("SELECT id FROM public.users WHERE email=$1", &[&email])
        .await
        .unwrap();
    fixture
        .f
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    let unclaimed = fixture.unclaimed().await;
    fixture.finish().await;
    assert!(blocked, "request must have reached the claim lock");
    assert_eq!(response.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(rows.is_empty() && unclaimed);
    assert!(response.1.get("data").is_none_or(Value::is_null));
}
