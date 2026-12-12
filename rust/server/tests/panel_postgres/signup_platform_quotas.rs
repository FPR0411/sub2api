//! Verify post-signup quota snapshots through the original authenticated API.
use super::{Invitations, StatusCode, Value, application, json, panel_config, register};

async fn view(result: &(StatusCode, Value)) -> (StatusCode, Value) {
    let token = result.1["data"]["access_token"]
        .as_str()
        .unwrap_or_default();
    super::super::get("/api/v1/user/platform-quotas", token).await
}

async fn collect_users(fixture: &mut Invitations, emails: &[String]) -> usize {
    let rows = fixture
        .f
        .db
        .query(
            "SELECT id FROM public.users WHERE email=ANY($1)",
            &[&emails],
        )
        .await
        .unwrap();
    fixture
        .f
        .users
        .extend(rows.iter().map(|row| row.get::<_, i64>(0)));
    rows.len()
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn global_and_email_limits_are_snapshotted_per_field_at_signup() {
    let mut fixture = Invitations::new().await;
    let router = application(panel_config()).unwrap();
    let emails =
        ["global", "patched"].map(|tag| format!("{}-{tag}@example.invalid", fixture.f.prefix));
    fixture
        .set(
            "default_platform_quotas",
            &json!({
                "openai":{"daily":3.25,"weekly":7.125,"monthly":100},
                "grok":{"monthly":0}, "gemini":{}, "anthropic":null,
                "composite":{"daily":11}, "unknown":{"monthly":10}
            })
            .to_string(),
        )
        .await;
    fixture
        .set(
            "auth_source_default_email_platform_quotas",
            &json!({
                "openai":{"daily":0,"weekly":null,"monthly":8.25},
                "ollama_cloud":{"weekly":21.5},"grok":null,"ignored":{"monthly":2}
            })
            .to_string(),
        )
        .await;
    let original = register(&router, &emails[0], &fixture.codes[0]).await;
    fixture
        .set("auth_source_default_email_grant_on_signup", "true")
        .await;
    let patched = register(&router, &emails[1], &fixture.codes[4]).await;
    fixture.set("default_platform_quotas", "{}").await;
    fixture
        .set("auth_source_default_email_platform_quotas", "{}")
        .await;
    let first = view(&original).await;
    let second = view(&patched).await;
    let count = collect_users(&mut fixture, &emails).await;
    let snapshots = fixture.f.db.query(
        "SELECT q.user_id, count(*), count(DISTINCT q.created_at), bool_and(q.created_at=q.updated_at)
         FROM public.user_platform_quotas q JOIN public.users u ON u.id=q.user_id
         WHERE u.email=ANY($1) AND q.deleted_at IS NULL GROUP BY q.user_id ORDER BY count(*)",
        &[&&emails[..]],
    ).await.unwrap();
    fixture.finish().await;
    assert_eq!(original.0, StatusCode::OK);
    assert_eq!(patched.0, StatusCode::OK);
    assert_eq!(count, 2);
    assert_eq!(snapshots.len(), 2);
    for (result, expected, daily, monthly, stored) in [
        (first, 2, 3.25, 100.0, &snapshots[0]),
        (second, 3, 0.0, 8.25, &snapshots[1]),
    ] {
        assert_eq!(result.0, StatusCode::OK);
        let rows = result.1["data"]["platform_quotas"].as_array().unwrap();
        assert_eq!(rows.len(), expected);
        assert_eq!(stored.get::<_, i64>(1), expected as i64);
        assert_eq!(stored.get::<_, i64>(2), 1);
        assert!(stored.get::<_, bool>(3));
        let platform = |name| rows.iter().find(|row| row["platform"] == name).unwrap();
        let openai = platform("openai");
        assert_eq!(openai["daily_limit_usd"], daily);
        assert_eq!(openai["weekly_limit_usd"], 7.125);
        assert_eq!(openai["monthly_limit_usd"], monthly);
        assert_eq!(platform("grok")["monthly_limit_usd"], 0.0);
        assert!(platform("grok")["daily_limit_usd"].is_null());
        if expected == 3 {
            assert_eq!(platform("ollama_cloud")["weekly_limit_usd"], 21.5);
        }
        for row in rows {
            for window in ["daily", "weekly", "monthly"] {
                assert_eq!(row[format!("{window}_usage_usd")], 0.0);
                assert!(row[format!("{window}_window_resets_at")].is_null());
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn malformed_layer_leaves_the_other_quota_layer_intact() {
    let mut fixture = Invitations::new().await;
    let router = application(panel_config()).unwrap();
    let emails =
        ["badglobal", "badpatch"].map(|tag| format!("{}-{tag}@example.invalid", fixture.f.prefix));
    fixture
        .set("auth_source_default_email_grant_on_signup", "true")
        .await;
    fixture
        .set(
            "default_platform_quotas",
            r#"{"grok":{"daily":1},"openai":{"weekly":"invalid"}}"#,
        )
        .await;
    fixture
        .set(
            "auth_source_default_email_platform_quotas",
            r#"{"deepseek":{"Daily":0,"extra":"ignored"}}"#,
        )
        .await;
    let first = register(&router, &emails[0], &fixture.codes[0]).await;
    fixture
        .set("default_platform_quotas", r#"{"deepseek":{"daily":2.5}}"#)
        .await;
    fixture
        .set("auth_source_default_email_platform_quotas", "[")
        .await;
    let second = register(&router, &emails[1], &fixture.codes[4]).await;
    let a = view(&first).await;
    let b = view(&second).await;
    let count = collect_users(&mut fixture, &emails).await;
    fixture.finish().await;
    for (signup, response, daily) in [(first, a, 0.0), (second, b, 2.5)] {
        assert_eq!(signup.0, StatusCode::OK);
        assert_eq!(response.0, StatusCode::OK);
        let rows = response.1["data"]["platform_quotas"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["platform"], "deepseek");
        assert_eq!(rows[0]["daily_limit_usd"], daily);
    }
    assert_eq!(count, 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn snapshot_write_failure_preserves_committed_account_and_invitation() {
    let mut fixture = Invitations::new().await;
    let router = application(panel_config()).unwrap();
    let email = format!("{}-overflow@example.invalid", fixture.f.prefix);
    // One out-of-range NUMERIC(20,10) causes PostgreSQL to reject the entire batch.
    fixture
        .set(
            "default_platform_quotas",
            r#"{"anthropic":{"daily":5},"openai":{"monthly":10000000000}}"#,
        )
        .await;
    let registered = register(&router, &email, &fixture.codes[0]).await;
    let result = view(&registered).await;
    let claimed: bool = fixture.f.db.query_one(
        "SELECT EXISTS (SELECT 1 FROM public.redeem_codes r JOIN public.users u ON u.id=r.used_by
         WHERE r.code=$1 AND u.email=$2 AND r.status='used' AND r.used_at IS NOT NULL)",
        &[&fixture.codes[0], &email],
    ).await.unwrap().get(0);
    let count = collect_users(&mut fixture, &[email]).await;
    fixture.finish().await;
    assert_eq!(registered.0, StatusCode::OK);
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(result.1["data"]["platform_quotas"], json!([]));
    assert!(claimed);
    assert_eq!(count, 1);
}
