//! Login-time recovery of a missed email first-bind grant (not a signup bonus).
use super::{Fixture, StatusCode, SystemTime, application, panel_config, router_json_request};
use serde_json::{Value, json};
use tokio_postgres::Row;

const PASSWORD: &str = "synthetic-first-bind-password";
const ENABLED: &str = "auth_source_default_email_grant_on_first_bind";
const BALANCE: &str = "auth_source_default_email_balance";
const CONCURRENCY: &str = "auth_source_default_email_concurrency";
const TERMS: &str = "auth_source_default_email_subscriptions";
const DUAL: &str = "auth_service_dual_write";
const SETTINGS: &[(&str, &str)] = &[
    ("backend_mode_enabled", "false"),
    ("turnstile_enabled", "false"),
    ("tencent_captcha_enabled", "false"),
    ("aliyun_captcha_enabled", "false"),
    ("totp_enabled", "false"),
    ("default_balance", "7.25"),
    ("default_concurrency", "3"),
    ("default_subscriptions", "[]"),
    ("auth_source_default_email_grant_on_signup", "false"),
    (ENABLED, "true"),
    (BALANCE, " 1.23456789 "),
    (CONCURRENCY, " 2 "),
    (TERMS, "[]"),
];

struct Login {
    f: Fixture,
    id: i64,
    email: String,
    group: i64,
    saved: Vec<Row>,
}

impl Login {
    async fn new() -> Self {
        let mut f = Fixture::new().await;
        let (id, email, _) = f.user("user").await;
        let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
        let hash = worker.hash(PASSWORD.as_bytes()).await.unwrap();
        f.db.execute(
            "UPDATE public.users SET password_hash=$2 WHERE id=$1",
            &[&id, &hash.expose_hash()],
        )
        .await
        .unwrap();
        let group = f.db.query_one(
            "INSERT INTO public.groups(name,subscription_type) VALUES($1,'subscription') RETURNING id",
            &[&f.prefix],
        ).await.unwrap().get(0);
        let keys: Vec<_> = SETTINGS.iter().map(|e| e.0).collect();
        let saved =
            f.db.query(
                "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
                &[&keys],
            )
            .await
            .unwrap();
        let fixture = Self {
            f,
            id,
            email,
            group,
            saved,
        };
        for &(k, v) in SETTINGS {
            fixture.set(k, v).await;
        }
        fixture
    }

    async fn set(&self, key: &str, value: &str) {
        assert!(SETTINGS.iter().any(|item| item.0 == key));
        self.f.db.execute(
            "INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
            &[&key, &value],
        ).await.unwrap();
    }

    async fn identity(&self, owner: i64, source: &str) {
        self.f.db.execute(
            "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,verified_at,metadata)
             VALUES($1,'email','email',$2,now(),jsonb_build_object('source',$3::text))",
            &[&owner, &self.email, &source],
        ).await.unwrap();
    }

    async fn login(&self, app: axum::Router) -> (StatusCode, Value) {
        router_json_request(
            app,
            "POST",
            "/api/v1/auth/login",
            "",
            json!({"email":self.email,"password":PASSWORD}),
        )
        .await
    }

    async fn state(&self) -> Row {
        self.f.db.query_one(
            "SELECT u.balance::text,u.concurrency,u.total_recharged::text,u.last_login_at IS NOT NULL,
                (SELECT count(*) FROM public.user_provider_default_grants WHERE user_id=u.id AND provider_type='email' AND grant_reason='first_bind'),
                (SELECT count(*) FROM public.user_subscriptions WHERE user_id=u.id AND deleted_at IS NULL),
                (SELECT notes FROM public.user_subscriptions WHERE user_id=u.id AND group_id=$2 AND deleted_at IS NULL),
                (SELECT round(extract(epoch FROM expires_at-starts_at)/86400)::int FROM public.user_subscriptions
                 WHERE user_id=u.id AND group_id=$2 AND deleted_at IS NULL)
             FROM public.users u WHERE u.id=$1", &[&self.id, &self.group],
        ).await.unwrap()
    }

    async fn finish(mut self) {
        let keys: Vec<_> = SETTINGS.iter().map(|e| e.0).collect();
        let tx = self.f.db.transaction().await.unwrap();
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
        let existed: Vec<&str> = self.saved.iter().map(|row| row.get(0)).collect();
        tx.execute(
            "DELETE FROM public.settings WHERE key=ANY($1) AND NOT(key=ANY($2))",
            &[&keys, &existed],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.user_subscriptions WHERE user_id=$1",
            &[&self.id],
        )
        .await
        .unwrap();
        tx.execute("DELETE FROM public.groups WHERE id=$1", &[&self.group])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        self.f.cleanup().await;
    }
}

fn check(row: &Row, amount: &str, concurrency: i32, grants: i64, subscriptions: i64) {
    assert_eq!(row.get::<_, i64>(4), grants, "email first-bind claims");
    assert_eq!(row.get::<_, &str>(0), amount);
    assert_eq!(row.get::<_, i32>(1), concurrency);
    assert_eq!(
        row.get::<_, &str>(2),
        "3.25000000",
        "a grant is not a recharge"
    );
    assert_eq!(row.get::<_, i64>(5), subscriptions);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_logins_apply_one_additive_email_grant_and_one_term_list() {
    let fixture = Login::new().await;
    fixture
        .identity(fixture.id, "  auth_service_dual_write\t")
        .await;
    fixture.f.db.execute(
        "INSERT INTO public.user_provider_default_grants(user_id,provider_type,grant_reason) VALUES($1,'email','signup'),($1,'oidc','first_bind')",
        &[&fixture.id],
    ).await.unwrap();
    fixture
        .set(
            "default_subscriptions",
            r#"[{"group_id":9223372036854775807,"validity_days":3}]"#,
        )
        .await;
    fixture.set(
        TERMS,
        &json!([{"group_id":fixture.group,"validity_days":2},{"group_id":fixture.group,"validity_days":4}])
            .to_string(),
    )
    .await;
    let (a, b) = tokio::join!(
        fixture.login(application(panel_config()).unwrap()),
        fixture.login(application(panel_config()).unwrap())
    );
    let first = fixture.state().await;
    fixture.set(BALANCE, "90").await;
    let again = fixture.login(application(panel_config()).unwrap()).await;
    let after = fixture.state().await;
    fixture.finish().await;
    for result in [a, b, again] {
        assert_eq!(result.0, StatusCode::OK);
    }
    for row in [first, after] {
        check(&row, "13.73456789", 6, 1, 1);
        assert_eq!(
            row.get::<_, &str>(6),
            "auto assigned by first bind defaults\nauto assigned by first bind defaults"
        );
        assert_eq!(row.get::<_, i32>(7), 6);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unavailable_second_group_rolls_back_every_grant_effect_but_not_login() {
    let fixture = Login::new().await;
    fixture.identity(fixture.id, DUAL).await;
    let app = application(panel_config()).unwrap();
    fixture.set(
        TERMS,
        &json!([{"group_id":fixture.group,"validity_days":5},{"group_id":i64::MAX,"validity_days":4}])
            .to_string(),
    )
    .await;
    let login = fixture.login(app.clone()).await;
    let before = fixture.state().await;
    fixture.set(TERMS, "[]").await;
    fixture
        .set(
            "default_subscriptions",
            &json!([{"group_id":fixture.group,"validity_days":3}]).to_string(),
        )
        .await;
    fixture.set(BALANCE, "-1").await;
    fixture.set(CONCURRENCY, "0").await;
    let retry = fixture.login(app).await;
    let after = fixture.state().await;
    fixture.finish().await;
    assert_eq!(login.0, StatusCode::OK);
    assert!(login.1["data"]["access_token"].is_string());
    assert!(before.get::<_, bool>(3));
    check(&before, "12.50000000", 4, 0, 0);
    assert_eq!(retry.0, StatusCode::OK);
    assert_eq!(retry.1["data"]["user"]["balance"], 12.5);
    check(&after, "19.75000000", 7, 1, 1);
    assert_eq!(after.get::<_, i32>(7), 3);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_owned_dual_write_with_explicit_switch_receives_defaults() {
    let mut fixture = Login::new().await;
    let (another, _, _) = fixture.f.user("user").await;
    let app = application(panel_config()).unwrap();
    let mut attempts = Vec::new();
    let mut observed = Vec::new();
    for (owner, source) in [
        (None, ""),
        (Some(another), DUAL),
        (Some(fixture.id), "user_repo_update"),
        (Some(fixture.id), "auth_service_email_bind"),
        (Some(fixture.id), DUAL),
    ] {
        fixture.f.db.execute(
            "DELETE FROM public.auth_identities WHERE provider_subject=$1 AND provider_type='email' AND provider_key='email'",
            &[&fixture.email],
        ).await.unwrap();
        if let Some(owner) = owner {
            fixture.identity(owner, source).await;
        }
        if owner == Some(fixture.id) && source == DUAL {
            fixture.set(ENABLED, "TRUE").await;
        }
        attempts.push(fixture.login(app.clone()).await.0);
        let current = fixture.f.db.query_one(
            "SELECT user_id, metadata->>'source' FROM public.auth_identities WHERE provider_subject=$1 AND provider_type='email' AND provider_key='email'",
            &[&fixture.email],
        ).await.unwrap();
        observed.push((
            current,
            owner.unwrap_or(fixture.id),
            if owner.is_none() {
                "auth_service_login_backfill"
            } else {
                source
            },
        ));
    }
    let before = fixture.state().await;
    fixture.set(ENABLED, "true").await;
    fixture.set(BALANCE, "0").await;
    fixture.set(CONCURRENCY, "invalid").await;
    let valid = fixture.login(app).await;
    let after = fixture.state().await;
    fixture.finish().await;
    assert!(attempts.iter().all(|s| *s == StatusCode::OK));
    for (row, id, source) in observed {
        assert_eq!(row.get::<_, i64>(0), id);
        assert_eq!(row.get::<_, &str>(1), source);
    }
    check(&before, "12.50000000", 4, 0, 0);
    assert_eq!(valid.0, StatusCode::OK);
    check(&after, "12.50000000", 9, 1, 0);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn oversize_setting_and_sql_overflow_leave_one_permit_available_for_retry() {
    let fixture = Login::new().await;
    fixture.identity(fixture.id, DUAL).await;
    let store = super::LocalStore::new_local(
        super::pg(),
        super::StoreLimits {
            connections: 1,
            admitted: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let user = store.identity_by_id(fixture.id).await.unwrap();
    fixture.set(TERMS, &" ".repeat(65_537)).await;
    let too_large = store.record_successful_login(&user).await;
    let first = fixture.state().await;
    let after_size = store.snapshot();
    fixture.set(TERMS, "[]").await;
    fixture.set(CONCURRENCY, "2147483647").await;
    let overflow = store.record_successful_login(&user).await;
    let second = fixture.state().await;
    let after_overflow = store.snapshot();
    fixture.set(CONCURRENCY, "2").await;
    let success = store.record_successful_login(&user).await;
    let third = fixture.state().await;
    let recovered = store.snapshot();
    fixture.finish().await;
    too_large.unwrap();
    overflow.unwrap();
    success.unwrap();
    for (state, snapshot) in [(first, after_size), (second, after_overflow)] {
        check(&state, "12.50000000", 4, 0, 0);
        assert!(state.get::<_, bool>(3));
        assert_eq!(snapshot.admitted, 0);
        assert_eq!(snapshot.connections, 0);
    }
    check(&third, "13.73456789", 6, 1, 0);
    assert_eq!(recovered.admitted, 0);
    assert_eq!(recovered.available, 1);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn totp_grant_waits_for_successful_second_factor() {
    let fixture = Login::new().await;
    fixture.identity(fixture.id, DUAL).await;
    fixture.set("totp_enabled", "true").await;
    let encrypted =
        "AAAAAAAAAAAAAAAAs/elvRvCx7HeFnhbYMT/AJa7vDZ/ZOnti2Hdqc9BUWS0cfOsgFDYJQQpj1fQiHvk";
    fixture
        .f
        .db
        .execute(
            "UPDATE public.users SET totp_enabled=true,totp_secret_encrypted=$2 WHERE id=$1",
            &[&fixture.id, &encrypted],
        )
        .await
        .unwrap();
    let mut config = panel_config();
    config.panel.as_mut().unwrap().totp_encryption_key = Some("42".repeat(32));
    let app = application(config).unwrap();
    let pending = fixture.login(app.clone()).await;
    let verify = |code: &str| {
        router_json_request(
            app.clone(),
            "POST",
            "/api/v1/auth/login/2fa",
            "",
            json!({"temp_token":pending.1["data"]["temp_token"],"totp_code":code}),
        )
    };
    let bad = verify("xxxxxx").await;
    let before = fixture.state().await;
    let ok = verify(&super::synthetic_totp_code()).await;
    let after = fixture.state().await;
    fixture.finish().await;
    assert_eq!(pending.1["data"]["requires_2fa"], true);
    assert_eq!(bad.1["reason"], "TOTP_INVALID_CODE");
    check(&before, "12.50000000", 4, 0, 0);
    assert_eq!(ok.0, StatusCode::OK);
    check(&after, "13.73456789", 6, 1, 0);
}
