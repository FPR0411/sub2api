//! Exercise the authenticated bind with codes delivered to the loopback fixture.
use super::{BLOCKED, Binding, Row, StatusCode, Value, json, router_json_request, signed_token};
use sub2api_auth::{derived_token_version, password::PasswordWorker};

const BIND: &str = "/api/v1/user/account-bindings/email";
pub(super) const PASSWORD: &str = "synthetic-mailbox-password";
const TERMS: &str = "auth_source_default_email_subscriptions";

impl Binding {
    pub(super) async fn writer(synthetic: bool) -> Self {
        let mut b = Self::new().await;
        b.set("turnstile_enabled", "false").await;
        let worker = PasswordWorker::new(Default::default()).unwrap();
        let hash = worker.hash(PASSWORD.as_bytes()).await.unwrap();
        if synthetic {
            b.email = format!("{}@oidc-connect.invalid", b.f.prefix);
        }
        b.f.db
            .execute(
                "UPDATE public.users SET email=$2,password_hash=$3 WHERE id=$1",
                &[&b.id, &b.email, &hash.expose_hash()],
            )
            .await
            .unwrap();
        b.token = signed_token(
            b.id,
            &b.email,
            "user",
            derived_token_version(&b.email, hash.expose_hash(), 0),
        );
        b.f.db.execute(
            "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
             VALUES($1,'oidc','oidc',$2)", &[&b.id, &b.f.prefix],
        ).await.unwrap();
        b
    }

    pub(super) async fn password_login(&self) -> (StatusCode, Value) {
        self.password_login_as(&self.email).await
    }

    pub(super) async fn password_login_as(&self, email: &str) -> (StatusCode, Value) {
        self.login(email, PASSWORD).await
    }

    async fn login(&self, email: &str, password: &str) -> (StatusCode, Value) {
        router_json_request(
            self.app.clone(),
            "POST",
            "/api/v1/auth/login",
            "",
            json!({"email":email,"password":password}),
        )
        .await
    }

    async fn code(&self, email: &str) -> String {
        let (response, (_, code)) = self.received(email).await;
        assert_eq!(response.0, StatusCode::OK, "mail fixture");
        assert_eq!(code.len(), 6);
        code
    }

    async fn bind(&self, email: &str, code: &str, password: &str) -> (StatusCode, Value) {
        router_json_request(
            self.app.clone(),
            "POST",
            BIND,
            &self.token,
            json!({"email":email,"password":password,"verify_code":code,"user_id":-1}),
        )
        .await
    }

    async fn persisted(&self, target: &str) -> Row {
        self.f.db.query_one(
            "SELECT u.email, u.balance::text, u.concurrency, u.total_recharged::text,
                (SELECT count(*) FROM public.user_provider_default_grants WHERE user_id=u.id AND provider_type='email' AND grant_reason='first_bind'),
                (SELECT count(*) FROM public.auth_identities WHERE user_id=u.id AND provider_type='email'),
                (SELECT metadata->>'source' FROM public.auth_identities WHERE user_id=u.id AND provider_type='email' AND provider_key='email' AND provider_subject=$2 AND verified_at IS NOT NULL),
                (SELECT count(*) FROM public.user_subscriptions WHERE user_id=u.id AND deleted_at IS NULL),
                (SELECT count(*) FROM public.audit_logs WHERE actor_user_id=u.id AND path=$3 AND method='POST'
                    AND action='user.account_bindings.email.create' AND auth_method='jwt'
                    AND status_code=200 AND request_body='' AND credential_masked='')
             FROM public.users u WHERE u.id=$1", &[&self.id, &target, &BIND],
        ).await.unwrap()
    }

    async fn finish_write(self) {
        self.f
            .db
            .execute(
                "DELETE FROM public.audit_logs WHERE actor_user_id=ANY($1) AND path=$2",
                &[&self.f.users, &BIND],
            )
            .await
            .unwrap();
        self.f
            .db
            .execute(
                "DELETE FROM public.user_subscriptions WHERE user_id=ANY($1)",
                &[&self.f.users],
            )
            .await
            .unwrap();
        self.f
            .db
            .execute("DELETE FROM public.groups WHERE name=$1", &[&self.f.prefix])
            .await
            .unwrap();
        self.finish().await;
    }
}

fn unchanged(row: &Row, email: &str) {
    assert_eq!(row.get::<_, &str>(0), email);
    assert_eq!(row.get::<_, &str>(1), "12.50000000");
    assert_eq!(row.get::<_, i32>(2), 4);
    for index in [4, 5, 7, 8] {
        assert_eq!(row.get::<_, i64>(index), 0);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn initial_bind_sets_a_password_and_commits_defaults_with_the_vue_profile() {
    let b = Binding::writer(true).await;
    let group: i64 = b.f.db.query_one(
        "INSERT INTO public.groups(name,subscription_type) VALUES($1,'subscription') RETURNING id", &[&b.f.prefix],
    ).await.unwrap().get(0);
    b.set(
        TERMS,
        &json!([{"group_id":group,"validity_days":3}]).to_string(),
    )
    .await;
    let target = format!("{}+first@example.invalid", b.f.prefix);
    let code = b.code(&target).await;
    let password = "new-synthetic-password";
    let other = b.bind(&target.replace("+first", ""), &code, password).await;
    let bound = b
        .bind(&target.to_uppercase(), &format!(" {code} "), password)
        .await;
    let state = b.persisted(&target).await;
    let old = b.login(&target, PASSWORD).await;
    let new = b.login(&target, password).await;
    let final_state = b.persisted(&target).await;
    b.finish_write().await;
    assert_eq!(bound.0, StatusCode::OK);
    assert_eq!(other.1["reason"], "INVALID_VERIFY_CODE");
    let user = &bound.1["data"];
    assert_eq!(user["email"], target);
    assert_eq!(user["email_bound"], true);
    assert_eq!(user["oidc_bound"], true);
    assert_eq!(user["balance"], 14.75);
    assert_eq!(user["concurrency"], 7);
    assert!(user.get("password_hash").is_none() && user.get("run_mode").is_none());
    for row in [state, final_state] {
        assert_eq!(row.get::<_, &str>(0), target);
        assert_eq!(row.get::<_, &str>(1), "14.75000000");
        assert_eq!(row.get::<_, i32>(2), 7);
        assert_eq!(row.get::<_, &str>(3), "3.25000000");
        for index in [4, 5, 7, 8] {
            assert_eq!(row.get::<_, i64>(index), 1);
        }
        assert_eq!(row.get::<_, &str>(6), "auth_service_email_bind");
    }
    assert_eq!(old.0, StatusCode::UNAUTHORIZED);
    assert_eq!(new.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn replacement_requires_current_password_consumes_code_and_revokes_sessions() {
    let b = Binding::writer(false).await;
    let session = b.login(&b.email, PASSWORD).await;
    let another = b.login(&b.email, PASSWORD).await;
    let target = b.email.replace('@', "+new@");
    let code = b.code(&target).await;
    let wrong = b.bind(&target, &code, "incorrect").await;
    let replay = b.bind(&target, &code, PASSWORD).await;
    let target = target.replace("+new@", "+final@");
    let fresh = b.code(&target).await;
    let changed = b.bind(&target, &fresh, PASSWORD).await;
    let row = b.persisted(&target).await;
    let old_access = router_json_request(
        b.app.clone(),
        "GET",
        "/api/v1/user/profile",
        &b.token,
        Value::Null,
    )
    .await;
    let mut refresh = Vec::new();
    for login in [session, another] {
        let token = login.1["data"]["refresh_token"].as_str().unwrap();
        refresh.push(
            router_json_request(
                b.app.clone(),
                "POST",
                "/api/v1/auth/refresh",
                "",
                json!({"refresh_token":token}),
            )
            .await,
        );
    }
    let old_login = b.login(&b.email, PASSWORD).await;
    let login = b.login(&target, PASSWORD).await;
    b.finish_write().await;
    assert_eq!(wrong.1["reason"], "PASSWORD_INCORRECT");
    assert_eq!(replay.1["reason"], "INVALID_VERIFY_CODE");
    assert_eq!(changed.0, StatusCode::OK);
    assert_eq!(changed.1["data"]["email"], target);
    assert_eq!(row.get::<_, &str>(0), target);
    assert_eq!(row.get::<_, &str>(1), "12.50000000");
    assert_eq!(row.get::<_, i64>(4), 0);
    assert_eq!(row.get::<_, i64>(5), 1);
    assert_eq!(row.get::<_, &str>(6), "auth_service_email_bind");
    assert_eq!(row.get::<_, i64>(8), 1);
    assert_eq!(old_access.0, StatusCode::UNAUTHORIZED);
    assert_eq!(old_access.1["code"], "TOKEN_REVOKED");
    for result in refresh {
        assert_eq!(result.0, StatusCode::UNAUTHORIZED);
        assert_eq!(result.1["reason"], "REFRESH_TOKEN_INVALID");
    }
    assert_eq!(old_login.0, StatusCode::UNAUTHORIZED);
    assert_eq!(login.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn validation_consumption_order_and_policy_are_checked_again_after_delivery() {
    let b = Binding::writer(true).await;
    let target = format!("{}@example.invalid", b.f.prefix);
    let code = b.code(&target).await;
    let anonymous = router_json_request(b.app.clone(), "POST", BIND, "", Value::Null).await;
    let missing = router_json_request(
        b.app.clone(),
        "POST",
        BIND,
        &b.token,
        json!({"email":target}),
    )
    .await;
    let reserved = b.bind("x@linuxdo-connect.invalid", &code, PASSWORD).await;
    let empty = b.bind(&target, &code, "  ").await;
    let absent = b.bind(&target, " ", PASSWORD).await;
    let short = b.bind(&target, &code, "short").await;
    let consumed = b.bind(&target, &code, PASSWORD).await;
    let target = target.replace('@', "+policy@");
    let next = b.code(&target).await;
    b.set(BLOCKED, &json!([target]).to_string()).await;
    let blocked = b.bind(&target, &next, PASSWORD).await;
    b.set(BLOCKED, "[]").await;
    let replay = b.bind(&target, &next, PASSWORD).await;
    let row = b.persisted(&target).await;
    let email = b.email.clone();
    b.finish_write().await;
    assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
    assert_eq!(missing.0, StatusCode::BAD_REQUEST);
    for (response, reason) in [
        (reserved, "EMAIL_RESERVED"),
        (empty, "PASSWORD_REQUIRED"),
        (absent, "EMAIL_VERIFY_REQUIRED"),
        (short, "PASSWORD_TOO_SHORT"),
        (consumed, "INVALID_VERIFY_CODE"),
        (blocked, "EMAIL_BLOCKED"),
        (replay, "INVALID_VERIFY_CODE"),
    ] {
        assert_eq!(response.0, StatusCode::BAD_REQUEST);
        assert_eq!(response.1["reason"], reason);
    }
    unchanged(&row, &email);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn foreign_identity_and_failed_grant_rollback_credentials_and_ownership() {
    let mut b = Binding::writer(true).await;
    let (other, _, _) = b.f.user("user").await;
    let target = format!("{}@example.invalid", b.f.prefix);
    let code = b.code(&target).await;
    b.f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject) VALUES($1,'email','email',$2)", &[&other,&target]).await.unwrap();
    let conflict = b.bind(&target, &code, PASSWORD).await;
    let owner: i64 = b.f.db.query_one("SELECT user_id FROM public.auth_identities WHERE provider_type='email' AND provider_subject=$1", &[&target]).await.unwrap().get(0);
    let new = target.replace('@', "+retry@");
    let fresh = b.code(&new).await;
    b.set(
        TERMS,
        r#"[{"group_id":9223372036854775807,"validity_days":7}]"#,
    )
    .await;
    let failed = b.bind(&new, &fresh, PASSWORD).await;
    let state = b.persisted(&new).await;
    let access = router_json_request(
        b.app.clone(),
        "GET",
        "/api/v1/user/profile",
        &b.token,
        Value::Null,
    )
    .await;
    let email = b.email.clone();
    b.finish_write().await;
    assert_eq!(conflict.0, StatusCode::CONFLICT);
    assert_eq!(conflict.1["reason"], "EMAIL_EXISTS");
    assert_eq!(owner, other);
    assert_eq!(failed.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(access.0, StatusCode::OK);
    unchanged(&state, &email);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn two_accounts_with_delivered_alias_codes_can_only_bind_one_inbox_once() {
    let mut b = Binding::writer(true).await;
    let (other, _, _) = b.f.user("user").await;
    let other_email = format!("{}-other@wechat-connect.invalid", b.f.prefix);
    b.f.db
        .execute(
            "UPDATE public.users SET email=$2 WHERE id=$1",
            &[&other, &other_email],
        )
        .await
        .unwrap();
    let version = derived_token_version(&other_email, "synthetic-password-1", 0);
    let other_token = signed_token(other, &other_email, "user", version);
    let a = format!("{}+a@example.invalid", b.f.prefix);
    let c = a.replace("+a@", "+b@");
    let code_a = b.code(&a).await;
    let first_token = std::mem::replace(&mut b.token, other_token.clone());
    let code_c = b.code(&c).await;
    b.token = first_token;
    let (left, right) = tokio::join!(
        b.bind(&a, &code_a, PASSWORD),
        router_json_request(
            b.app.clone(),
            "POST",
            BIND,
            &other_token,
            json!({"email":c,"verify_code":code_c,"password":PASSWORD})
        )
    );
    let row = b.f.db.query_one(
        "SELECT count(*) FILTER(WHERE email=$2 OR email=$3),sum(balance)::text,sum(concurrency),
           (SELECT count(*) FROM public.user_provider_default_grants WHERE user_id=ANY($1)),
           (SELECT count(*) FROM public.auth_identities WHERE user_id=ANY($1) AND provider_type='email')
         FROM public.users WHERE id=ANY($1)", &[&b.f.users,&a,&c],
    ).await.unwrap();
    b.finish_write().await;
    let (ok, rejected) = if left.0 == StatusCode::OK {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(ok.0, StatusCode::OK);
    assert_eq!(rejected.0, StatusCode::CONFLICT);
    assert_eq!(rejected.1["reason"], "EMAIL_EXISTS");
    assert_eq!(row.get::<_, &str>(1), "27.25000000");
    assert_eq!(row.get::<_, i64>(2), 11);
    for index in [0, 3, 4] {
        assert_eq!(row.get::<_, i64>(index), 1);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn credentials_changed_during_alias_lock_wait_cannot_be_overwritten() {
    use std::time::Duration;
    let mut b = Binding::writer(true).await;
    let target = format!("{}+waiting@example.invalid", b.f.prefix);
    let code = b.code(&target).await;
    let key = format!("users:email-alias-identity:{}@example.invalid", b.f.prefix);
    let lock = key.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
    }) as i64;
    let tx = b.f.db.transaction().await.unwrap();
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&lock])
        .await
        .unwrap();
    let change = async {
        let waited = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let waiting: bool = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory'
                      AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok();
        tx.execute(
            "UPDATE public.users SET password_hash='synthetic-concurrent-change' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        waited
    };
    let (response, waited) = tokio::join!(
        router_json_request(
            b.app.clone(),
            "POST",
            BIND,
            &b.token,
            json!({"email":target,"verify_code":code,"password":PASSWORD})
        ),
        change,
    );
    let state = b.persisted(&target).await;
    let kept: bool =
        b.f.db
            .query_one(
                "SELECT password_hash='synthetic-concurrent-change' FROM public.users WHERE id=$1",
                &[&b.id],
            )
            .await
            .unwrap()
            .get(0);
    let email = b.email.clone();
    b.finish_write().await;
    assert!(waited && kept);
    assert_eq!(response.0, StatusCode::UNAUTHORIZED);
    assert_eq!(response.1["code"], "TOKEN_REVOKED");
    unchanged(&state, &email);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn rebinding_same_address_preserves_owned_metadata_but_rotates_credentials() {
    let b = Binding::writer(false).await;
    b.f.db.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,verified_at,metadata)
         VALUES($1,'email','email',$2,now(),jsonb_build_object('source','legacy_source'))", &[&b.id, &b.email],
    ).await.unwrap();
    let code = b.code(&b.email).await;
    let same = b.bind(&b.email, &code, PASSWORD).await;
    let row = b.persisted(&b.email).await;
    let old = router_json_request(
        b.app.clone(),
        "GET",
        "/api/v1/user/profile",
        &b.token,
        Value::Null,
    )
    .await;
    let fresh = b.login(&b.email, PASSWORD).await;
    b.finish_write().await;
    assert_eq!(same.0, StatusCode::OK);
    assert_eq!(row.get::<_, i64>(4), 0);
    assert_eq!(row.get::<_, i64>(5), 1);
    assert_eq!(row.get::<_, &str>(6), "legacy_source");
    assert_eq!(old.0, StatusCode::UNAUTHORIZED);
    assert_eq!(fresh.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_first_bind_grants_do_not_prevent_initial_password_setup() {
    let b = Binding::writer(true).await;
    b.set("auth_source_default_email_grant_on_first_bind", "false")
        .await;
    b.set(
        TERMS,
        r#"[{"group_id":9223372036854775807,"validity_days":2}]"#,
    )
    .await;
    let email = format!("{}@example.invalid", b.f.prefix);
    let code = b.code(&email).await;
    let result = b.bind(&email, &code, PASSWORD).await;
    let row = b.persisted(&email).await;
    b.finish_write().await;
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(row.get::<_, &str>(0), email);
    assert_eq!(row.get::<_, &str>(1), "12.50000000");
    assert_eq!(row.get::<_, i32>(2), 4);
    assert_eq!(row.get::<_, i64>(4), 0);
    assert_eq!(row.get::<_, i64>(5), 1);
    assert_eq!(row.get::<_, i64>(7), 0);
}
