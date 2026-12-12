//! Registration promo codes against the original Go tables. No shared test codes.
use super::super::get;
use super::{Invitations, StatusCode, Value, application, json, panel_config, router_json_request};

const PREVIEW: &str = "/api/v1/auth/validate-promo-code";
const SWITCH: &str = "promo_code_enabled";

pub(super) async fn promo(f: &Invitations, tag: &str, amount: &str, max: i32, used: i32) -> String {
    f.f.db
        .query_one(
            "INSERT INTO public.promo_codes(code,bonus_amount,max_uses,used_count)
         VALUES(upper(md5($1::text)),$2::text::numeric,$3,$4) RETURNING code",
            &[&format!("{}-{tag}", f.f.prefix), &amount, &max, &used],
        )
        .await
        .unwrap()
        .get(0)
}

pub(super) async fn finish(mut f: Invitations, codes: &[&str], emails: &[String]) {
    let users =
        f.f.db
            .query(
                "SELECT id FROM public.users WHERE email=ANY($1)",
                &[&emails],
            )
            .await
            .unwrap();
    f.f.users
        .extend(users.iter().map(|row| row.get::<_, i64>(0)));
    f.f.db
        .execute(
            "DELETE FROM public.promo_codes WHERE code=ANY($1)",
            &[&codes],
        )
        .await
        .unwrap();
    f.finish().await;
}

async fn signup(
    router: axum::Router,
    email: &str,
    invitation: &str,
    code: &str,
) -> (StatusCode, Value) {
    router_json_request(
        router,
        "POST",
        "/api/v1/auth/register",
        "",
        json!({
            "email":email, "password":"synthetic-promo-password", "invitation_code":invitation,
            "promo_code":format!("  {}\t", code.to_ascii_lowercase())
        }),
    )
    .await
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn preview_checks_switch_before_body_and_never_reserves_a_use() {
    let f = Invitations::new().await;
    let app = application(panel_config()).unwrap();
    let validate = |value| router_json_request(app.clone(), "POST", PREVIEW, "", value);
    let code = promo(&f, "preview", "1.23456789", 1, 0).await;
    let free = promo(&f, "free", "0", 0, 123).await;
    f.set("backend_mode_enabled", "true").await;
    let backend = validate(Value::Null).await;
    f.set("backend_mode_enabled", "false").await;
    f.set(SWITCH, "false").await;
    let off = validate(Value::Null).await;
    f.f.db
        .execute("DELETE FROM public.settings WHERE key=$1", &[&SWITCH])
        .await
        .unwrap();
    let empty = validate(json!({"code":""})).await;
    let blank = validate(json!({"code":"  "})).await;
    let missing = validate(json!({"code":format!("{code}x")})).await;
    let valid = validate(json!({"code":format!("  {}\n", code.to_ascii_lowercase())})).await;
    let zero = validate(json!({"code":free})).await;
    let untouched: bool = f.f.db.query_one(
        "SELECT used_count=0 AND NOT EXISTS(SELECT 1 FROM public.promo_code_usages WHERE promo_code_id=p.id)
         FROM public.promo_codes p WHERE code=$1", &[&code],
    ).await.unwrap().get(0);
    f.f.db
        .execute(
            "UPDATE public.promo_codes SET used_count=1 WHERE code=$1",
            &[&code],
        )
        .await
        .unwrap();
    let exhausted = validate(json!({"code":code})).await;
    f.f.db
        .execute(
            "UPDATE public.promo_codes SET status='disabled' WHERE code=$1",
            &[&code],
        )
        .await
        .unwrap();
    let disabled = validate(json!({"code":code})).await;
    f.f.db
        .execute(
            "UPDATE public.promo_codes SET expires_at=now()-interval '1 second' WHERE code=$1",
            &[&code],
        )
        .await
        .unwrap();
    let expired = validate(json!({"code":code})).await;
    let malformed = validate(json!({"code":123})).await;
    let throttled = validate(json!({"code":free})).await;
    finish(f, &[&code, &free], &[]).await;
    assert_eq!(backend.0, StatusCode::FORBIDDEN);
    assert_eq!(empty.0, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.0, StatusCode::BAD_REQUEST);
    assert_eq!(throttled.0, StatusCode::TOO_MANY_REQUESTS);
    assert!(untouched);
    for (response, reason) in [
        (off, "PROMO_CODE_DISABLED"),
        (blank, "PROMO_CODE_INVALID"),
        (missing, "PROMO_CODE_NOT_FOUND"),
        (exhausted, "PROMO_CODE_MAX_USED"),
        (disabled, "PROMO_CODE_DISABLED"),
        (expired, "PROMO_CODE_EXPIRED"),
    ] {
        assert_eq!(response.0, StatusCode::OK);
        assert_eq!(
            response.1,
            json!({"code":0,"message":"success","data":{"valid":false,"error_code":reason}})
        );
    }
    assert_eq!(valid.0, StatusCode::OK);
    assert_eq!(
        valid.1["data"],
        json!({"valid":true,"bonus_amount":1.23456789})
    );
    assert_eq!(zero.0, StatusCode::OK);
    assert_eq!(zero.1["data"], json!({"valid":true}));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn last_slot_credits_exactly_one_of_two_committed_signups() {
    let mut f = Invitations::new().await;
    let code = promo(&f, "last", "1.23456789", 1, 0).await;
    let emails = ["left", "right"].map(|tag| format!("{}-{tag}@example.invalid", f.f.prefix));
    // Hold the promo row until both independent applications have committed their users.
    let lock = f.f.db.transaction().await.unwrap();
    lock.query_one(
        "SELECT id FROM public.promo_codes WHERE code=$1 FOR UPDATE",
        &[&code],
    )
    .await
    .unwrap();
    let release = async {
        let ready = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let count: i64 = lock
                    .query_one(
                        "SELECT count(*) FROM public.users WHERE email=ANY($1)",
                        &[&&emails[..]],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if count == 2 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok();
        lock.rollback().await.unwrap();
        ready
    };
    let (one, two, committed) = tokio::join!(
        signup(
            application(panel_config()).unwrap(),
            &emails[0],
            &f.codes[0],
            &code
        ),
        signup(
            application(panel_config()).unwrap(),
            &emails[1],
            &f.codes[4],
            &code
        ),
        release
    );
    let rows = f.f.db.query(
        "SELECT u.id, u.balance::text, u.total_recharged::text, p.used_count, x.bonus_amount::text,
                r.used_by=u.id AND r.status='used'
         FROM public.users u JOIN public.redeem_codes r ON r.used_by=u.id
         CROSS JOIN public.promo_codes p LEFT JOIN public.promo_code_usages x ON x.promo_code_id=p.id AND x.user_id=u.id
         WHERE u.email=ANY($1) AND p.code=$2 ORDER BY u.balance", &[&&emails[..],&code]).await.unwrap();
    finish(f, &[&code], &emails).await;
    assert_eq!(one.0, StatusCode::OK);
    assert_eq!(two.0, StatusCode::OK);
    assert!(committed);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, &str>(1), "2.25000000");
    assert_eq!(rows[0].get::<_, &str>(2), "0.00000000");
    assert_eq!(rows[0].get::<_, Option<&str>>(4), None);
    assert_eq!(rows[1].get::<_, &str>(1), "3.48456789");
    assert_eq!(rows[1].get::<_, &str>(2), "1.23456789");
    assert_eq!(rows[1].get::<_, &str>(4), "1.23456789");
    for row in &rows {
        assert!(row.get::<_, bool>(5));
        assert_eq!(row.get::<_, i32>(3), 1);
        let result = [&one, &two]
            .into_iter()
            .find(|r| r.1["data"]["user"]["id"] == row.get::<_, i64>(0))
            .unwrap();
        for (field, col) in [("balance", 1), ("total_recharged", 2)] {
            assert_eq!(
                result.1["data"]["user"][field],
                row.get::<_, &str>(col).parse::<f64>().unwrap()
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn promo_expiring_while_waiting_for_its_lock_is_not_credited() {
    let mut f = Invitations::new().await;
    let code = promo(&f, "deadline", "1", 1, 0).await;
    let email = format!("{}-deadline@example.invalid", f.f.prefix);
    let tx = f.f.db.transaction().await.unwrap();
    tx.query_one(
        "SELECT id FROM public.promo_codes WHERE code=$1 FOR UPDATE",
        &[&code],
    )
    .await
    .unwrap();
    let expire = async {
        let waited = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let waiting: bool = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks
                   WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok();
        // The deadline is after the waiting transaction started, but before it acquires the lock.
        tx.execute(
            "UPDATE public.promo_codes SET expires_at=clock_timestamp() WHERE code=$1",
            &[&code],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        waited
    };
    let (result, waited) = tokio::join!(
        signup(
            application(panel_config()).unwrap(),
            &email,
            &f.codes[0],
            &code
        ),
        expire
    );
    let unused:bool=f.f.db.query_one("SELECT used_count=0 AND NOT EXISTS (SELECT 1 FROM public.promo_code_usages WHERE promo_code_id=p.id) FROM public.promo_codes p WHERE code=$1", &[&code]).await.unwrap().get(0);
    finish(f, &[&code], &[email]).await;
    assert_eq!(result.0, StatusCode::OK);
    assert!(waited);
    assert!(unused);
    assert_eq!(result.1["data"]["user"]["balance"], 2.25);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn counter_overflow_rolls_back_bonus_and_usage_but_preserves_signup() {
    let f = Invitations::new().await;
    let code = promo(&f, "overflow", "9", 0, i32::MAX).await;
    let email = format!("{}-overflow@example.invalid", f.f.prefix);
    f.set("default_platform_quotas", r#"{"openai":{"daily":5}}"#)
        .await;
    let result = signup(
        application(panel_config()).unwrap(),
        &email,
        &f.codes[0],
        &code,
    )
    .await;
    let profile = get(
        "/api/v1/user/profile",
        result.1["data"]["access_token"]
            .as_str()
            .unwrap_or_default(),
    )
    .await;
    let rows =
        f.f.db
            .query(
                "SELECT u.balance=2.25 AND u.total_recharged=0 AND p.used_count=2147483647
          AND NOT EXISTS(SELECT 1 FROM public.promo_code_usages WHERE promo_code_id=p.id)
          AND q.daily_limit_usd=5 AND r.used_by=u.id AND r.status='used'
         FROM public.users u JOIN public.user_platform_quotas q ON u.id=q.user_id
         CROSS JOIN public.promo_codes p CROSS JOIN public.redeem_codes r
         WHERE u.email=$1 AND p.code=$2 AND r.code=$3",
                &[&email, &code, &f.codes[0]],
            )
            .await
            .unwrap();
    finish(f, &[&code], &[email]).await;
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(profile.0, StatusCode::OK);
    assert_eq!(profile.1["data"]["balance"], 2.25);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get::<_, bool>(0));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn failed_quota_batch_does_not_skip_the_bonus() {
    let f = Invitations::new().await;
    let code = promo(&f, "quota", "0.125", 1, 0).await;
    let email = format!("{}-quota@example.invalid", f.f.prefix);
    f.set(
        "default_platform_quotas",
        r#"{"openai":{"monthly":10000000000}}"#,
    )
    .await;
    let result = signup(
        application(panel_config()).unwrap(),
        &email,
        &f.codes[0],
        &code,
    )
    .await;
    let rows = f.f.db.query(
        "SELECT u.balance=2.375 AND u.total_recharged=0.125 AND p.used_count=1
           AND x.bonus_amount=0.125 AND NOT EXISTS (SELECT 1 FROM public.user_platform_quotas WHERE user_id=u.id)
         FROM public.users u JOIN public.promo_code_usages x ON x.user_id=u.id
         JOIN public.promo_codes p ON p.id=x.promo_code_id WHERE u.email=$1 AND p.code=$2", &[&email,&code]
    ).await.unwrap();
    finish(f, &[&code], &[email]).await;
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(result.1["data"]["user"]["balance"], 2.375);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get::<_, bool>(0));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_switch_enables_grants_but_disabled_or_expired_codes_leave_no_usage() {
    let f = Invitations::new().await;
    f.set("invitation_code_enabled", "false").await;
    let code = promo(&f, "settings", "2.5", 0, 0).await;
    let emails =
        ["off", "absent", "expired"].map(|name| format!("{}-{name}@example.invalid", f.f.prefix));
    let app = application(panel_config()).unwrap();
    f.set(SWITCH, "false").await;
    let off = signup(app.clone(), &emails[0], "", &code).await;
    f.f.db
        .execute("DELETE FROM public.settings WHERE key=$1", &[&SWITCH])
        .await
        .unwrap();
    let on = signup(app.clone(), &emails[1], "", &code).await;
    f.f.db
        .execute(
            "UPDATE public.promo_codes SET expires_at=now()-interval '1 second' WHERE code=$1",
            &[&code],
        )
        .await
        .unwrap();
    let expired = signup(app, &emails[2], "", &code).await;
    let rows=f.f.db.query("SELECT u.email, p.used_count FROM public.promo_codes p
        JOIN public.promo_code_usages x ON p.id=x.promo_code_id JOIN public.users u ON u.id=x.user_id
        WHERE p.code=$1",&[&code]).await.unwrap();
    finish(f, &[&code], &emails).await;
    for (result, balance) in [(off, 2.25), (on, 4.75), (expired, 2.25)] {
        assert_eq!(result.0, StatusCode::OK);
        assert_eq!(result.1["data"]["user"]["balance"], balance);
    }
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, &str>(0), emails[1]);
    assert_eq!(rows[0].get::<_, i32>(1), 1);
}
