//! Signup defaults on the unmodified subscription schema and available-groups API.
use super::super::{RuntimeConfig, get};
use super::{Invitations, StatusCode, Value, application, json, panel_config, register};

const NOTE: &str = "auto assigned by signup defaults";
const SOURCE: &str = "auth_source_default_email_subscriptions";
const ENABLED: &str = "auth_source_default_email_grant_on_signup";

async fn group(fixture: &Invitations, tag: &str, kind: &str) -> i64 {
    fixture.f.db.query_one(
        "INSERT INTO public.groups(name,subscription_type,is_exclusive) VALUES($1,$2,true) RETURNING id",
        &[&format!("{}-{tag}", fixture.f.prefix), &kind],
    ).await.unwrap().get(0)
}

fn grant(group_id: i64, days: i64) -> Value {
    json!({"group_id":group_id,"validity_days":days})
}

async fn visible(signup: &(StatusCode, Value)) -> (StatusCode, Value) {
    let token = signup.1["data"]["access_token"]
        .as_str()
        .unwrap_or_default();
    get("/api/v1/groups/available", token).await
}

fn has_group(view: &(StatusCode, Value), id: i64) -> bool {
    assert_eq!(view.0, StatusCode::OK);
    view.1["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["id"] == id)
}

async fn finish(mut fixture: Invitations, emails: &[String], groups: &[i64]) {
    let users = fixture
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
        .extend(users.iter().map(|r| r.get::<_, i64>(0)));
    fixture
        .f
        .db
        .execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();
    fixture.finish().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn global_terms_extend_once_per_entry_and_email_replaces_the_list() {
    let fixture = Invitations::new().await;
    let router = application(RuntimeConfig {
        timezone: "America/New_York".into(),
        ..panel_config()
    })
    .unwrap();
    let global = group(&fixture, "global", "subscription").await;
    let source = group(&fixture, "email", "subscription").await;
    let emails =
        ["global", "email"].map(|name| format!("{}-{name}@example.invalid", fixture.f.prefix));
    // Pick a date well inside the opposite DST season. Use local noon to
    // avoid testing a nonexistent or ambiguous wall clock on transition day.
    let days: i32 = fixture
        .f
        .db
        .query_one(
            "WITH clock AS (SELECT now() AT TIME ZONE 'America/New_York' AS t)
         SELECT d FROM clock, generate_series(35,310,7) d
         WHERE ((t::date+d+time '12:00') AT TIME ZONE 'America/New_York') -
               ((t::date+time '12:00') AT TIME ZONE 'America/New_York') <> d*interval '24 hours'
         ORDER BY d OFFSET 3 LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    fixture
        .set(
            "default_subscriptions",
            &json!([grant(global, i64::from(days) - 1), grant(global, 1)]).to_string(),
        )
        .await;
    fixture
        .set(SOURCE, &json!([grant(source, 99999)]).to_string())
        .await;
    let first = register(&router, &emails[0], &fixture.codes[0]).await;
    fixture.set(ENABLED, "true").await;
    let second = register(&router, &emails[1], &fixture.codes[4]).await;
    let a = visible(&first).await;
    let b = visible(&second).await;
    let rows = fixture.f.db.query(
        "SELECT s.group_id,s.notes, s.starts_at=s.assigned_at AND s.assigned_by IS NULL AND s.status='active'
                AND s.daily_window_start IS NULL AND s.weekly_window_start IS NULL AND s.monthly_window_start IS NULL
                AND s.daily_usage_usd=0 AND s.weekly_usage_usd=0 AND s.monthly_usage_usd=0,
                s.expires_at = ((s.starts_at AT TIME ZONE 'America/New_York' + make_interval(days=>$2)) AT TIME ZONE 'America/New_York'),
                s.expires_at-s.starts_at <> $2::int*interval '24 hours',
                s.expires_at = timestamptz '2099-12-31 23:59:59+00'
         FROM public.user_subscriptions s JOIN public.users u ON u.id=s.user_id
         WHERE u.email=ANY($1) AND s.deleted_at IS NULL ORDER BY s.group_id", &[&&emails[..],&days],
    ).await.unwrap();
    finish(fixture, &emails, &[global, source]).await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(second.0, StatusCode::OK);
    assert_eq!(rows.len(), 2);
    assert!(has_group(&a, global) && !has_group(&a, source));
    assert!(has_group(&b, source) && !has_group(&b, global));
    assert!(rows.iter().all(|row| row.get::<_, bool>(2)));
    assert_eq!(rows[0].get::<_, i64>(0), global);
    assert_eq!(rows[0].get::<_, &str>(1), format!("{NOTE}\n{NOTE}"));
    assert!(rows[0].get::<_, bool>(3) && rows[0].get::<_, bool>(4));
    assert_eq!(rows[1].get::<_, i64>(0), source);
    assert_eq!(rows[1].get::<_, &str>(1), NOTE);
    assert!(rows[1].get::<_, bool>(5));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn locked_group_does_not_abort_later_terms_or_platform_quotas() {
    check_locked_group(false).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn subscription_deadline_keeps_prior_term_and_allows_quota_on_one_connection() {
    check_locked_group(true).await;
}

async fn check_locked_group(batch_timeout: bool) {
    use super::super::{LocalStore, StoreLimits, pg};
    use std::time::Duration;
    use sub2api_store::registration::PasswordRegistration;
    let mut fixture = Invitations::new().await;
    let blocked = group(&fixture, "blocked", "subscription").await;
    let available = group(&fixture, "available", "subscription").await;
    let mut grants = vec![grant(blocked, 4), grant(available, 3)];
    if batch_timeout {
        grants.insert(0, grant(available, 2));
    }
    let defaults = Value::Array(grants).to_string();
    let quotas = r#"{"gemini":{"monthly":3}}"#;
    fixture.set("default_subscriptions", &defaults).await;
    fixture.set("default_platform_quotas", quotas).await;
    let store = LocalStore::new_local(
        pg(),
        StoreLimits {
            connections: 1,
            admitted: 1,
            operation_timeout: Duration::from_millis(if batch_timeout { 800 } else { 6000 }),
            statement_timeout: Duration::from_millis(if batch_timeout { 5000 } else { 250 }),
            ..StoreLimits::default()
        },
    )
    .unwrap();
    let email = format!("{}-locked@example.invalid", fixture.f.prefix);
    // The FK check on a new subscription must wait for this row lock.
    let tx = fixture.f.db.transaction().await.unwrap();
    tx.query_one(
        "SELECT id FROM public.groups WHERE id=$1 FOR UPDATE",
        &[&blocked],
    )
    .await
    .unwrap();
    let result = store
        .create_password_account(PasswordRegistration {
            invitation: None,
            promo_code: None,
            affiliate_code: None,
            domain_quota: None,
            email: &email,
            password_hash: &"x".repeat(60),
            balance: "0",
            concurrency: 1,
            rpm_limit: 0,
            settings: &[
                ("default_subscriptions", Some(&defaults)),
                ("default_platform_quotas", Some(quotas)),
            ],
        })
        .await;
    tx.rollback().await.unwrap();
    let rows = fixture
        .f
        .db
        .query(
            "SELECT s.group_id, q.monthly_limit_usd=3, (s.expires_at::date-s.starts_at::date)
         FROM public.users u
         JOIN public.user_subscriptions s ON s.user_id=u.id
         JOIN public.user_platform_quotas q ON q.user_id=u.id AND q.platform='gemini'
         WHERE u.email=$1",
            &[&email],
        )
        .await
        .unwrap();
    finish(fixture, &[email], &[blocked, available]).await;
    assert!(result.is_ok());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, i64>(0), available);
    assert!(rows[0].get::<_, bool>(1));
    assert_eq!(rows[0].get::<_, i32>(2), if batch_timeout { 2 } else { 3 });
    assert_eq!(store.snapshot().admitted, 0);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn invalid_entries_fall_back_but_unavailable_groups_do_not_restore_global_grants() {
    let fixture = Invitations::new().await;
    let router = application(panel_config()).unwrap();
    let global = group(&fixture, "global", "subscription").await;
    let plain = group(&fixture, "plain", "standard").await;
    let deleted = group(&fixture, "deleted", "subscription").await;
    let valid = group(&fixture, "valid", "subscription").await;
    fixture
        .f
        .db
        .execute(
            "UPDATE public.groups SET deleted_at=now() WHERE id=$1",
            &[&deleted],
        )
        .await
        .unwrap();
    let emails = ["empty", "badtype", "unavailable", "mixed"]
        .map(|name| format!("{}-{name}@example.invalid", fixture.f.prefix));
    fixture.set("invitation_code_enabled", "false").await;
    fixture.set(ENABLED, "true").await;
    fixture
        .set(
            "default_subscriptions",
            &json!([grant(global, 7)]).to_string(),
        )
        .await;
    fixture
        .set("default_platform_quotas", r#"{"openai":{"daily":5}}"#)
        .await;
    let mut results = Vec::new();
    for (email, items) in emails.iter().zip([
        json!([null, grant(0, 4), grant(valid, -1)]),
        json!([grant(valid,2),{"group_id":valid,"validity_days":"3"}]),
        json!([grant(deleted, 10)]),
        json!([
            grant(plain, 1),
            grant(deleted, 1),
            grant(i64::MAX, 1),
            grant(valid, 3)
        ]),
    ]) {
        fixture.set(SOURCE, &items.to_string()).await;
        let result = register(&router, email, "").await;
        results.push((result.0, visible(&result).await));
    }
    let rows = fixture
        .f
        .db
        .query(
            "SELECT u.email,s.group_id,(s.expires_at::date-s.starts_at::date),q.daily_limit_usd=5
         FROM public.users u LEFT JOIN public.user_subscriptions s ON s.user_id=u.id
         LEFT JOIN public.user_platform_quotas q ON q.user_id=u.id AND q.platform='openai'
         WHERE u.email=ANY($1)",
            &[&&emails[..]],
        )
        .await
        .unwrap();
    finish(fixture, &emails, &[global, plain, deleted, valid]).await;
    for (status, _) in &results {
        assert_eq!(*status, StatusCode::OK);
    }
    assert_eq!(rows.len(), 4);
    let expected = [
        (Some(global), Some(7)),
        (Some(global), Some(7)),
        (None, None),
        (Some(valid), Some(3)),
    ];
    for ((email, (_, view)), (id, days)) in emails.iter().zip(&results).zip(expected) {
        let row = rows.iter().find(|r| r.get::<_, &str>(0) == email).unwrap();
        assert_eq!(row.get::<_, Option<i64>>(1), id);
        assert_eq!(row.get::<_, Option<i32>>(2), days);
        assert!(row.get::<_, bool>(3));
        for group in [global, valid, plain, deleted] {
            assert_eq!(has_group(view, group), id == Some(group));
        }
    }
}
