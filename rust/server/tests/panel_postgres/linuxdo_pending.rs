//! Follow an actual mock authorization to the pending boundary, not adoption.
use super::*;
use serde_json::json;
const SESSION: &str = "oauth_pending_session";
const FAILURE: &str = "session_error&error_message=failed+to+continue+oauth+bind";
fn config(mock: &Mock) -> crate::RuntimeConfig {
    let mut cfg = settings(&format!("{}/authorize", mock.origin), "client_secret_basic").unwrap();
    cfg.panel = crate::panel_config().panel;
    let provider = &mut cfg.linuxdo_connect;
    provider.use_pkce = true;
    provider.local_userinfo_mock = true;
    provider.local_pending_fixture = true;
    cfg
}
#[test]
fn no_json_switch_or_other_database_can_enable_pending_writes() {
    let value = json!({"linuxdo_connect":{"authorize_url":"http://127.0.0.1:4332/authorize","local_token_mock":"none","local_userinfo_mock":true,"local_pending_fixture":true}});
    assert!(crate::RuntimeConfig::from_json(value.to_string().as_bytes()).is_err());
    let mut cfg = settings("http://127.0.0.1:4332/authorize", "none").unwrap();
    cfg.linuxdo_connect.local_pending_fixture = true;
    assert!(
        cfg.validate().is_err(),
        "missing mock userinfo must be rejected"
    );
    cfg.linuxdo_connect.local_userinfo_mock = true;
    assert!(cfg.validate().is_err(), "missing panel must be rejected");
    cfg.panel = crate::panel_config().panel;
    cfg.panel.as_mut().unwrap().database_url =
        "host=127.0.0.1 port=55432 user=postgres dbname=other".into();
    assert!(cfg.validate().is_err(), "non-fixture database accepted");
}
async fn start(mock: &Mock) -> (Binding, Jar, String) {
    let app = crate::application(config(mock)).unwrap();
    let mut b = configured().await;
    b.set(CLIENT, ID).await;
    b.set(SECRET_KEY, SECRET).await;
    b.app = app;
    let (b, jar, query) = context(b).await;
    (b, jar, query.replace("exchange-only", "profile-root"))
}
async fn rows(b: &Binding) -> Vec<tokio_postgres::Row> {
    b.f.db.query("SELECT session_token, browser_session_key, provider_subject, resolved_email,
            redirect_to,upstream_identity_claims::text,local_flow_state::text,
            intent='bind_current_user' AND provider_type='linuxdo' AND provider_key='linuxdo'
            AND consumed_at IS NULL AND expires_at-created_at=interval '15 minutes'
            AND expires_at>statement_timestamp()+interval '14 minutes'
            AND registration_password_hash='' AND completion_code_hash='' AND completion_code_expires_at IS NULL
            AND email_verified_at IS NULL AND password_verified_at IS NULL AND totp_verified_at IS NULL
            FROM public.pending_auth_sessions WHERE target_user_id=$1 ORDER BY id", &[&b.id]).await.unwrap()
}
async fn finish(b: Binding) {
    b.f.db
        .execute(
            "DELETE FROM public.pending_auth_sessions WHERE target_user_id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    b.finish().await;
}
fn issued(reply: &Reply, tls: bool) -> String {
    assert_eq!(reply.status, StatusCode::FOUND);
    assert!(reply.headers[LOCATION] == "/auth/linuxdo/callback");
    assert!(reply.body.is_empty());
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert_eq!(reply.headers["referrer-policy"], "no-referrer");
    let mut jar = cookies(reply, tls);
    let token = jar.remove(SESSION).expect("pending cookie");
    assert!(
        token.len() == 48
            && token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(jar.len(), 6);
    assert!(jar.values().all(|v| v.is_empty()) && !jar.contains_key(BROWSER));
    token
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn committed_session_matches_claims_browser_and_scoped_cookie() {
    let mock = Mock::new().await;
    let (b, jar, q) = start(&mock).await;
    let before = snapshot(&b).await;
    let result = callback(&b, &q, &jar, true).await;
    let pending = rows(&b).await;
    let after = snapshot(&b).await;
    finish(b).await;
    assert_eq!(pending.len(), 1);
    let row = &pending[0];
    let token = issued(&result, true);
    assert!(row.get::<_, String>(0) == token && row.get::<_, String>(1) == jar[BROWSER]);
    assert!(
        row.get::<_, String>(2) == "A-1_x"
            && row.get::<_, String>(3) == "linuxdo-A-1_x@linuxdo-connect.invalid"
    );
    assert_eq!(row.get::<_, String>(4), "/profile");
    let claims: Value = serde_json::from_str(row.get(5)).unwrap();
    assert!(
        claims
            == json!({"subject":"A-1_x","email":"linuxdo-A-1_x@linuxdo-connect.invalid","username":"linuxdo_A-1_x","suggested_display_name":"linuxdo_A-1_x","suggested_avatar_url":"","compat_email":"existing@example.invalid"})
    );
    let flow: Value = serde_json::from_str(row.get(6)).unwrap();
    assert!(flow == json!({"completion_response":{"redirect":"/profile"},"promo_code":"fixture"}));
    assert!(row.get::<_, bool>(7));
    assert_eq!(before.0, after.0);
    assert_eq!(before.1 + 1, after.1); // only the pending count increases
    assert_eq!(before.2, after.2);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn rejected_targets_return_a_fixed_error_without_issuing_a_cookie() {
    let mock = Mock::new().await;
    let (b, jar, q) = start(&mock).await;
    let mut replies = Vec::new();
    for change in [
        "status='disabled'",
        "status='active',deleted_at=now()",
        "deleted_at=NULL,email='non-fixture@example.invalid'",
    ] {
        b.f.db
            .execute(
                &format!("UPDATE public.users SET {change} WHERE id=$1"),
                &[&b.id],
            )
            .await
            .unwrap();
        replies.push(callback(&b, &q, &jar, false).await);
    }
    let pending = rows(&b).await;
    finish(b).await;
    assert!(pending.is_empty());
    for reply in replies {
        fragment(&reply, FAILURE);
        cleanup(&reply, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_callbacks_create_one_pending_row_for_the_same_browser() {
    let mock = Mock::new().await;
    let (b, mut jar, q) = start(&mock).await;
    jar.insert(
        "linuxdo_oauth_redirect".into(),
        "//bad.invalid/return".into(),
    );
    jar.remove("oauth_promo_code");
    let (one, two) = tokio::join!(callback(&b, &q, &jar, false), callback(&b, &q, &jar, false));
    let replay = callback(&b, &q, &jar, false).await;
    let pending = rows(&b).await;
    finish(b).await;
    assert_eq!(pending.len(), 1);
    let (ok, err) = if cookies(&one, false).contains_key(SESSION) {
        (one, two)
    } else {
        (two, one)
    };
    let token = issued(&ok, false);
    assert!(pending[0].get::<_, String>(0) == token);
    assert_eq!(pending[0].get::<_, String>(4), "/dashboard");
    let state: Value = serde_json::from_str(pending[0].get(6)).unwrap();
    assert!(state == json!({"completion_response":{"redirect":"/dashboard"}}));
    for r in [&err, &replay] {
        fragment(r, FAILURE);
        cleanup(r, false);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn target_lock_failure_leaves_no_cookie_then_same_pool_can_issue() {
    let mock = Mock::new().await;
    let (b, jar, q) = start(&mock).await;
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.users WHERE id=$1 FOR UPDATE",
            &[&b.id],
        )
        .await
        .unwrap();
    let blocked = timeout(Duration::from_secs(3), callback(&b, &q, &jar, false)).await;
    b.f.db.batch_execute("ROLLBACK").await.unwrap();
    let before = rows(&b).await;
    let result = callback(&b, &q, &jar, false).await;
    let after = rows(&b).await;
    finish(b).await;
    let blocked = blocked.expect("lock wait must be bounded");
    fragment(&blocked, FAILURE);
    cleanup(&blocked, false);
    assert!(before.is_empty());
    assert_eq!(after.len(), 1);
    assert!(after[0].get::<_, String>(0) == issued(&result, false));
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn consumed_browser_pair_cannot_be_reissued_but_a_fresh_start_can() {
    let mock = Mock::new().await;
    let (b, jar, q) = start(&mock).await;
    let first = callback(&b, &q, &jar, false).await;
    let token = cookies(&first, false).remove(SESSION).unwrap_or_default();
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let consumed = store
        .consume_pending_logout(&token, &jar[BROWSER])
        .await
        .unwrap();
    let replay = callback(&b, &q, &jar, false).await;
    let (b, next_jar, next_query) = context(b).await;
    let next = callback(
        &b,
        &next_query.replace("exchange-only", "profile-nested"),
        &next_jar,
        false,
    )
    .await;
    let remaining = rows(&b).await;
    finish(b).await;
    assert!(consumed);
    fragment(&replay, FAILURE);
    cleanup(&replay, false);
    assert!(issued(&first, false) != issued(&next, false));
    assert_eq!(remaining.len(), 2);
    assert!(
        remaining[1].get::<_, String>(2) == "123"
            && remaining[1].get::<_, String>(1) == next_jar[BROWSER]
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn mock_failures_and_invalid_signatures_never_issue_pending_rows() {
    let mock = Mock::new().await;
    let (b, mut jar, q) = start(&mock).await;
    let failed = callback(&b, &q.replace("profile-root", "error"), &jar, false).await;
    let missing = callback(&b, &q.replace("profile-root", "profile-empty"), &jar, false).await;
    jar.insert(TARGET.into(), "wrong".into());
    let invalid = callback(&b, &q, &jar, false).await;
    let pending = rows(&b).await;
    finish(b).await;
    assert!(pending.is_empty());
    fragment(&failed, FAILED);
    fragment(&missing, ERROR);
    fragment(&invalid, INVALID_BIND);
    for r in [&failed, &missing, &invalid] {
        cleanup(r, false);
    }
    assert_eq!(mock.log.lock().unwrap().len(), 3);
}

fn fixture_claims() -> Value {
    json!({"subject":"123","email":"linuxdo-123@linuxdo-connect.invalid","username":"linuxdo_123","suggested_display_name":"Local","suggested_avatar_url":""})
}
fn token_for(b: &Binding, suffix: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{}:{suffix}", b.f.prefix)))[..48].into()
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn session_token_collision_rolls_back_and_next_write_can_commit() {
    use sub2api_store::profile::PendingLinuxDoFixture;
    let mock = Mock::new().await;
    let (b, jar, q) = start(&mock).await;
    let response = callback(&b, &q, &jar, false).await;
    let original = cookies(&response, false)
        .remove(SESSION)
        .unwrap_or_default();
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let next_token = token_for(&b, "fresh");
    let claims = fixture_claims();
    let mut results = Vec::new();
    for token in [&original, &next_token] {
        let input = PendingLinuxDoFixture {
            intent: sub2api_store::profile::LinuxDoFixtureIntent::Bind(b.id),
            browser: &jar[STATE],
            token,
            redirect: "/dashboard",
            promo: None,
            claims: &claims,
        };
        results.push(store.create_linuxdo_fixture_session(input).await.is_ok());
    }
    let saved = rows(&b).await;
    finish(b).await;
    assert_eq!(results, [false, true]);
    assert_eq!(saved.len(), 2);
    assert!(
        saved[0].get::<_, String>(0) == original && saved[0].get::<_, String>(1) == jar[BROWSER]
    );
    assert!(
        saved[1].get::<_, String>(0) == next_token && saved[1].get::<_, String>(1) == jar[STATE]
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn store_refuses_unknown_nested_or_missing_claims_even_if_called_directly() {
    use sub2api_store::profile::PendingLinuxDoFixture;
    let mock = Mock::new().await;
    let (b, _, _) = start(&mock).await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let mut extra = fixture_claims();
    extra["access_token"] = json!("synthetic-only");
    let mut nested = fixture_claims();
    nested["username"] = json!({"private":"unused"});
    let mut missing = fixture_claims();
    missing.as_object_mut().unwrap().remove("username");
    let mut results = Vec::new();
    for (index, claims) in [extra, nested, missing].into_iter().enumerate() {
        let token = token_for(&b, &index.to_string());
        let browser = B64.encode([index as u8; 32]);
        let input = PendingLinuxDoFixture {
            intent: sub2api_store::profile::LinuxDoFixtureIntent::Bind(b.id),
            browser: &browser,
            token: &token,
            redirect: "/profile",
            promo: None,
            claims: &claims,
        };
        results.push(store.create_linuxdo_fixture_session(input).await.is_err());
    }
    let saved = rows(&b).await;
    finish(b).await;
    assert_eq!(results, [true, true, true]);
    assert!(saved.is_empty());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn issued_pair_reaches_the_exchange_boundary_without_consumption_or_adoption() {
    let mock = Mock::new().await;
    let (b, jar, q) = start(&mock).await;
    let issued_reply = callback(&b, &q, &jar, true).await;
    let token = cookies(&issued_reply, true)
        .remove(SESSION)
        .unwrap_or_default();
    let raw = format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(&token),
        B64.encode(&jar[BROWSER])
    );
    let before = snapshot(&b).await;
    let mut replies = Vec::new();
    for body in ["{}", r#"{"adopt_display_name":true,"adopt_avatar":true}"#] {
        let req = Request::post("/api/v1/auth/oauth/pending/exchange")
            .header("content-type", "application/json")
            .header("cookie", &raw)
            .body(Body::from(body))
            .unwrap();
        let (parts, body) = b.app.clone().oneshot(req).await.unwrap().into_parts();
        replies.push(Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes().to_vec(),
        });
    }
    let after = snapshot(&b).await;
    let pending = rows(&b).await;
    let decisions:i64=b.f.db.query_one("SELECT count(*) FROM public.identity_adoption_decisions d JOIN public.pending_auth_sessions s ON s.id=d.pending_auth_session_id WHERE s.target_user_id=$1",&[&b.id]).await.unwrap().get(0);
    finish(b).await;
    assert!(!token.is_empty());
    assert_eq!(before, after);
    assert_eq!(decisions, 0);
    assert_eq!(pending.len(), 1);
    assert!(pending[0].get::<_, bool>(7));
    let first = &replies[0];
    assert_eq!(first.status, StatusCode::OK);
    let value: Value = serde_json::from_slice(&first.body).unwrap();
    assert!(
        value
            == json!({"code":0,"message":"success","data":{"adoption_required":true,"suggested_display_name":"linuxdo_A-1_x","redirect":"/profile"}})
    );
    rejected(
        &replies[1],
        501,
        Some("PENDING_AUTH_COMPLETION_UNSUPPORTED"),
        "pending OAuth completion is not yet supported",
    );
    for r in replies {
        assert_eq!(r.headers["cache-control"], "no-store");
        assert!(!r.headers.contains_key(SET_COOKIE));
        assert!(!r.headers.contains_key(LOCATION));
    }
}

#[path = "linuxdo_confirm.rs"]
mod confirmation;
#[path = "linuxdo_login_pending.rs"]
mod existing_login;
