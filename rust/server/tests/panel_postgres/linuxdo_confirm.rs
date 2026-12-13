//! Real in-process mock start -> callback -> decline profile edits -> bind.
use super::*;
const API: &str = "/api/v1/auth/oauth/pending/exchange";
const DECLINE: &str = r#"{"adopt_display_name":false,"adopt_avatar":false}"#;
const GRANT: &str = "auth_source_default_linuxdo_grant_on_first_bind";
const TERMS: &str = "auth_source_default_linuxdo_subscriptions";
async fn issue(b: &Binding, jar: &Jar, query: &str) -> String {
    let result = callback(b, query, jar, true).await;
    let token = issued(&result, true);
    format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(token),
        B64.encode(&jar[BROWSER])
    )
}
async fn prepared(mock: &Mock) -> (Binding, String) {
    let (b, jar, q) = start(mock).await;
    let raw = issue(&b, &jar, &q).await;
    (b, raw)
}
pub(super) async fn post(app: &axum::Router, raw: &str, body: &str) -> Reply {
    let req = Request::post(API)
        .header("content-type", "application/json")
        .header("cookie", raw)
        .header("x-forwarded-proto", "https")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let (parts, body) = app.clone().oneshot(req).await.unwrap().into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}
async fn confirm(b: &Binding, raw: &str) -> Reply {
    post(&b.app, raw, DECLINE).await
}
pub(super) fn cleared(r: &Reply) {
    let values = r.headers.get_all(SET_COOKIE);
    assert_eq!(values.iter().count(), 2);
    for (header, key) in values.iter().zip([SESSION, BROWSER]) {
        assert!(
            header.is_sensitive()
                && header.to_str().unwrap()
                    == format!(
                        "{key}=; Path=/api/v1/auth/oauth; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
                    )
        );
    }
}
fn success(r: &Reply) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(LOCATION));
    cleared(r);
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(
        body == json!({"code":0,"message":"success","data":{"redirect":"/profile","adoption_required":true,"suggested_display_name":"linuxdo_A-1_x"}})
    );
}
fn reason(r: &Reply, code: u16, expected: &str) {
    assert_eq!(r.status.as_u16(), code);
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v["code"] == code && v["reason"] == expected && v.get("data").is_none());
    if code == 401 {
        cleared(r);
    } else {
        assert!(!r.headers.contains_key(SET_COOKIE));
    }
}
#[derive(Debug, PartialEq)]
struct Effects {
    identities: i64,
    decisions: i64,
    linked: i64,
    consumed: i64,
    grants: i64,
    original_profile: bool,
    expected_amounts: bool,
}
async fn effects(b: &Binding, granted: bool) -> Effects {
    let row=b.f.db.query_one(
        "SELECT (SELECT count(*) FROM public.auth_identities WHERE user_id=u.id AND provider_type='linuxdo'),
          (SELECT count(*) FROM public.identity_adoption_decisions d JOIN public.pending_auth_sessions s
           ON d.pending_auth_session_id=s.id WHERE s.target_user_id=u.id),
          (SELECT count(*) FROM public.identity_adoption_decisions d JOIN public.pending_auth_sessions s
           ON d.pending_auth_session_id=s.id JOIN public.auth_identities i ON d.identity_id=i.id
           WHERE s.target_user_id=u.id AND i.user_id=u.id AND i.provider_type='linuxdo' AND i.provider_key='linuxdo'
             AND i.provider_subject=s.provider_subject AND i.metadata=s.upstream_identity_claims
             AND i.issuer IS NULL AND NOT d.adopt_display_name AND NOT d.adopt_avatar),
          (SELECT count(*) FROM public.pending_auth_sessions WHERE target_user_id=u.id AND consumed_at IS NOT NULL),
          (SELECT count(*) FROM public.user_provider_default_grants WHERE user_id=u.id AND provider_type='linuxdo' AND grant_reason='first_bind'),
          u.username='panel-user-0' AND u.email=$2 AND NOT EXISTS(SELECT 1 FROM public.user_avatars WHERE user_id=u.id),
          CASE WHEN $3::boolean THEN u.balance=14.25 AND u.concurrency=6 ELSE u.balance=12.5 AND u.concurrency=4 END
         FROM public.users u WHERE u.id=$1",&[&b.id,&b.email,&granted]).await.unwrap();
    Effects {
        identities: row.get(0),
        decisions: row.get(1),
        linked: row.get(2),
        consumed: row.get(3),
        grants: row.get(4),
        original_profile: row.get(5),
        expected_amounts: row.get(6),
    }
}
fn expected(commits: i64, grants: i64) -> Effects {
    Effects {
        identities: commits.min(1),
        decisions: commits,
        linked: commits.min(1),
        consumed: commits,
        grants,
        original_profile: true,
        expected_amounts: true,
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn declining_profile_is_still_a_binding_and_replay_does_not_grant_twice() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    b.set(GRANT, "true").await;
    let first=post(&b.app,&raw,r#"{"adopt_avatar":false,"adopt_display_name":false,"target_user_id":1,"provider_subject":"wrong"}"#).await;
    let replay = confirm(&b, &raw).await;
    let saved = effects(&b, true).await;
    finish(b).await;
    success(&first);
    reason(&replay, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert_eq!(saved, expected(1, 1));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_confirmations_commit_one_decision_with_grants_off() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    let (a, c) = tokio::join!(confirm(&b, &raw), confirm(&b, &raw));
    let saved = effects(&b, false).await;
    finish(b).await;
    let (winner, other) = if a.status == StatusCode::OK {
        (a, c)
    } else {
        (c, a)
    };
    success(&winner);
    reason(&other, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert_eq!(saved, expected(1, 0));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn foreign_owner_cannot_be_reassigned_even_when_soft_deleted() {
    let mock = Mock::new().await;
    let (mut b, raw) = prepared(&mock).await;
    let (other, _, _) = b.f.user("user").await;
    b.f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata) VALUES($1,'linuxdo','linuxdo','A-1_x','{}')",&[&other]).await.unwrap();
    let active = confirm(&b, &raw).await;
    b.f.db
        .execute(
            "UPDATE public.users SET deleted_at=now() WHERE id=$1",
            &[&other],
        )
        .await
        .unwrap();
    let deleted = confirm(&b, &raw).await;
    let owned:i64=b.f.db.query_one("SELECT count(*) FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo' AND metadata='{}'",&[&other]).await.unwrap().get(0);
    let saved = effects(&b, false).await;
    finish(b).await;
    for r in [active, deleted] {
        reason(&r, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    }
    assert_eq!(owned, 1);
    assert_eq!(saved, expected(0, 0));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_subscription_rolls_back_identity_decision_credit_and_consumption() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    b.set(GRANT, "true").await;
    b.set(
        TERMS,
        r#"[{"group_id":9223372036854775807,"validity_days":7}]"#,
    )
    .await;
    let failed = confirm(&b, &raw).await;
    let reverted = effects(&b, false).await;
    b.set(TERMS, "[]").await;
    let retried = confirm(&b, &raw).await;
    let saved = effects(&b, true).await;
    finish(b).await;
    reason(&failed, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    assert_eq!(reverted, expected(0, 0));
    success(&retried);
    assert_eq!(saved, expected(1, 1));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_new_router_or_incomplete_decision_does_not_finish_an_issued_pair() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    let fresh = crate::application(config(&mock)).unwrap();
    let normal = crate::application(crate::panel_config()).unwrap();
    let mut results = vec![
        post(&fresh, &raw, DECLINE).await,
        post(&normal, &raw, DECLINE).await,
    ];
    for input in [
        r#"{"adopt_avatar":false}"#,
        r#"{"adopt_display_name":false}"#,
        r#"{"adopt_display_name":true}"#,
        r#"{"adopt_display_name":true,"adopt_avatar":null}"#,
        r#"{"adopt_display_name":false,"adopt_avatar":true}"#,
        r#"{"adopt_display_name":true,"adopt_avatar":true}"#,
    ] {
        results.push(post(&b.app, &raw, input).await);
    }
    let untouched = effects(&b, false).await;
    let final_reply = confirm(&b, &raw).await;
    finish(b).await;
    assert_eq!(untouched, expected(0, 0));
    for r in results {
        reason(&r, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
    }
    success(&final_reply);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn rebind_keeps_one_identity_and_moves_only_the_decision_link() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    b.set(GRANT, "true").await;
    let first = confirm(&b, &raw).await;
    let (b, jar, q) = context(b).await;
    let second_raw = issue(&b, &jar, &q.replace("exchange-only", "profile-root")).await;
    let second = confirm(&b, &second_raw).await;
    let current:bool=b.f.db.query_one("SELECT EXISTS(SELECT 1 FROM public.identity_adoption_decisions d JOIN public.pending_auth_sessions s ON s.id=d.pending_auth_session_id WHERE s.target_user_id=$1 AND s.browser_session_key=$2 AND d.identity_id IS NOT NULL)",&[&b.id,&jar[BROWSER]]).await.unwrap().get(0);
    let saved = effects(&b, true).await;
    finish(b).await;
    success(&first);
    success(&second);
    assert!(current);
    assert_eq!(saved, expected(2, 1));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_credentials_or_replaced_claims_are_not_authorized_by_the_pair() {
    for sql in [
        "UPDATE public.users SET password_hash='changed' WHERE id=$1",
        "UPDATE public.pending_auth_sessions SET upstream_identity_claims=upstream_identity_claims || '{\"username\":\"changed\"}'::jsonb WHERE target_user_id=$1",
        "UPDATE public.pending_auth_sessions SET intent='login' WHERE target_user_id=$1",
    ] {
        let mock = Mock::new().await;
        let (b, raw) = prepared(&mock).await;
        b.f.db.execute(sql, &[&b.id]).await.unwrap();
        let rejected = confirm(&b, &raw).await;
        let saved = effects(&b, false).await;
        finish(b).await;
        reason(&rejected, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
        assert_eq!(saved, expected(0, 0));
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn full_receipt_cache_never_inserts_an_unusable_pending_session() {
    let mock = Mock::new().await;
    let (b, mut jar, q) = start(&mock).await;
    let first = issue(&b, &jar, &q).await;
    let mut issued_count = 1;
    for i in 1..64u8 {
        jar.insert(BROWSER.into(), B64.encode([i; 32]));
        let reply = callback(&b, &q, &jar, true).await;
        if cookies(&reply, true).contains_key(SESSION) {
            issued_count += 1;
        }
    }
    jar.insert(BROWSER.into(), B64.encode([64u8; 32]));
    let blocked = callback(&b, &q, &jar, true).await;
    let full = rows(&b).await.len();
    let bound = confirm(&b, &first).await;
    let retry = callback(&b, &q, &jar, true).await;
    let count = rows(&b).await.len();
    finish(b).await;
    assert_eq!(issued_count, 64);
    fragment(&blocked, FAILURE);
    assert_eq!(full, 64);
    success(&bound);
    assert!(cookies(&retry, true).contains_key(SESSION));
    assert_eq!(count, 65);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn logout_and_confirmation_share_the_same_consumption_lock() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let pending = rows(&b).await;
    let token: &str = pending[0].get(0);
    let browser: &str = pending[0].get(1);
    let (logout, reply) = tokio::join!(
        store.consume_pending_logout(token, browser),
        confirm(&b, &raw)
    );
    let replay = confirm(&b, &raw).await;
    let saved = effects(&b, false).await;
    finish(b).await;
    if logout.unwrap() {
        reason(&reply, 401, "PENDING_AUTH_SESSION_CONSUMED");
        assert_eq!(
            saved,
            Effects {
                consumed: 1,
                ..expected(0, 0)
            }
        );
    } else {
        success(&reply);
        assert_eq!(saved, expected(1, 0));
    }
    reason(&replay, 401, "PENDING_AUTH_SESSION_CONSUMED");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn confirmation_lock_timeout_does_not_burn_the_pair() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.pending_auth_sessions WHERE target_user_id=$1 FOR UPDATE",
            &[&b.id],
        )
        .await
        .unwrap();
    let blocked = timeout(Duration::from_secs(3), confirm(&b, &raw)).await;
    b.f.db.batch_execute("ROLLBACK").await.unwrap();
    let before = effects(&b, false).await;
    let retry = confirm(&b, &raw).await;
    finish(b).await;
    reason(
        &blocked.expect("bounded lock wait"),
        500,
        "PENDING_AUTH_ADOPTION_APPLY_FAILED",
    );
    assert_eq!(before, expected(0, 0));
    success(&retry);
}

#[path = "linuxdo_name.rs"]
mod name;

#[path = "linuxdo_avatar.rs"]
mod avatar;
