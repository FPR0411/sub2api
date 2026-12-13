//! Public GET -> loopback code + profile -> existing identity -> pending login.
//! Nothing here authorizes login completion or changes an identity.
use super::*;
const LOGIN_FAILURE: &str = "session_error&error_message=failed+to+continue+oauth+login";

async fn login_start(mock: &Mock, fixture: bool) -> (Binding, Jar, String) {
    let mut cfg = config(mock);
    cfg.linuxdo_connect.local_pending_fixture = fixture;
    configured_login(cfg).await
}
async fn configured_login(cfg: crate::RuntimeConfig) -> (Binding, Jar, String) {
    let mut b = configured().await;
    b.set(CLIENT, ID).await;
    b.set(SECRET_KEY, SECRET).await;
    b.app = crate::application(cfg).unwrap();
    let req = Request::get("/api/v1/auth/oauth/linuxdo/start?redirect=/usage&promo_code=trial")
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    let (parts, body) = b.app.clone().oneshot(req).await.unwrap().into_parts();
    let reply = Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    };
    let mut jar = cookies(&reply, true);
    jar.retain(|_, value| !value.is_empty());
    let url = reqwest::Url::parse(reply.headers[LOCATION].to_str().unwrap()).unwrap();
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let query = format!("code=mock-profile-root&state={state}&target_user_id=1&email=ignored");
    (b, jar, query)
}
async fn link(b: &Binding) {
    b.f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
                    VALUES($1,'linuxdo','linuxdo','A-1_x','{\"keep\":true}')",&[&b.id]).await.unwrap();
}
fn unsupported(r: &Reply) {
    rejected(
        r,
        501,
        Some("LINUXDO_LOGIN_UNSUPPORTED"),
        "LinuxDo login is not yet supported",
    );
    cleanup(r, true);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn owner_email_and_upstream_claims_remain_distinct_without_login_or_grants() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
    b.set("auth_source_default_linuxdo_grant_on_first_bind", "true")
        .await;
    let before = snapshot(&b).await;
    let reply = callback(&b, &q, &jar, true).await;
    let saved=b.f.db.query("SELECT session_token,browser_session_key,upstream_identity_claims::text,local_flow_state::text,
        intent='login' AND provider_type='linuxdo' AND provider_key='linuxdo' AND provider_subject='A-1_x'
        AND resolved_email=$2 AND redirect_to='/usage' AND consumed_at IS NULL
        AND expires_at-created_at=interval '15 minutes' AND expires_at>statement_timestamp()+interval '14 minutes'
        AND registration_password_hash='' AND completion_code_hash='' AND completion_code_expires_at IS NULL
        AND email_verified_at IS NULL AND password_verified_at IS NULL AND totp_verified_at IS NULL
        FROM public.pending_auth_sessions WHERE target_user_id=$1", &[&b.id,&b.email]).await.unwrap();
    let unchanged:bool=b.f.db.query_one("SELECT metadata='{\"keep\":true}' AND verified_at IS NULL
        AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants WHERE user_id=$1 AND provider_type='linuxdo')
        FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo'",&[&b.id]).await.unwrap().get(0);
    let after = snapshot(&b).await;
    finish(b).await;
    let token = issued(&reply, true);
    assert_eq!(saved.len(), 1);
    let row = &saved[0];
    assert!(row.get::<_, bool>(4) && unchanged);
    assert!(row.get::<_, String>(0) == token && row.get::<_, String>(1) == jar[BROWSER]);
    let claims: Value = serde_json::from_str(row.get(2)).unwrap();
    assert!(
        claims
            == json!({"subject":"A-1_x","email":"linuxdo-A-1_x@linuxdo-connect.invalid","username":"linuxdo_A-1_x","suggested_display_name":"linuxdo_A-1_x","suggested_avatar_url":"","compat_email":"existing@example.invalid"})
    );
    let flow: Value = serde_json::from_str(row.get(3)).unwrap();
    assert!(flow == json!({"completion_response":{"redirect":"/usage"},"promo_code":"trial"}));
    assert_eq!(after, (before.0, before.1 + 1, before.2));
    let calls = mock.log.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert!(
        calls[0].form.get("code_verifier") == jar.get(VERIFIER) && calls[1].path == "/api/user"
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_or_partial_provider_triples_do_not_match_or_create_accounts() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    b.f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject) VALUES
        ($1,'oidc','linuxdo','A-1_x'),($1,'linuxdo','other','A-1_x'),($1,'linuxdo','linuxdo','a-1_x')",&[&b.id]).await.unwrap();
    let before = snapshot(&b).await;
    let users = async || -> i64 {
        b.f.db
            .query_one("SELECT count(*) FROM public.users", &[])
            .await
            .unwrap()
            .get(0)
    };
    let count = users().await;
    let missing = callback(&b, &q, &jar, true).await;
    let after = snapshot(&b).await;
    let final_count = users().await;
    link(&b).await;
    let found = callback(&b, &q, &jar, true).await;
    finish(b).await;
    unsupported(&missing);
    assert_eq!(before, after);
    assert_eq!(count, final_count);
    issued(&found, true);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn inactive_deleted_and_non_fixture_owners_cannot_receive_a_pending_login() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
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
        replies.push(callback(&b, &q, &jar, true).await);
    }
    let saved = rows(&b).await;
    finish(b).await;
    assert!(saved.is_empty());
    fragment(
        &replies[0],
        "session_error&error_description=user+is+not+active&error_message=USER_NOT_ACTIVE",
    );
    cleanup(&replies[0], true);
    for r in &replies[1..] {
        unsupported(r);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_explicit_login_with_valid_browser_state_can_reach_the_mock() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
    let mut invalid = Vec::new();
    for key in [INTENT, VERIFIER, BROWSER, STATE] {
        let mut broken = jar.clone();
        broken.remove(key);
        invalid.push(callback(&b, &q, &broken, true).await);
    }
    let mut mixed = jar.clone();
    mixed.insert(TARGET.into(), "not-a-binding".into());
    let mismatch = callback(&b, &q, &mixed, true).await;
    let mut unknown = jar.clone();
    unknown.insert(INTENT.into(), "other".into());
    let other = callback(&b, &q, &unknown, true).await;
    let saved = rows(&b).await;
    finish(b).await;
    assert!(saved.is_empty() && mock.log.lock().unwrap().is_empty());
    unsupported(&invalid[0]);
    unsupported(&other);
    fragment(
        &invalid[1],
        "missing_verifier&error_message=missing+pkce+verifier",
    );
    fragment(
        &invalid[2],
        "missing_browser_session&error_message=missing+oauth+browser+session",
    );
    fragment(&invalid[3], INVALID_STATE);
    fragment(&mismatch, INVALID_BIND);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_configured_exchange_without_the_private_fixture_still_stops_before_network() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, false).await;
    link(&b).await;
    let result = callback(&b, &q, &jar, true).await;
    let saved = rows(&b).await;
    finish(b).await;
    unsupported(&result);
    assert!(mock.log.lock().unwrap().is_empty() && saved.is_empty());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn provider_failures_do_not_resolve_an_owner_or_leak_details() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
    let token = callback(&b, &q.replace("profile-root", "error"), &jar, true).await;
    let profile = callback(&b, &q.replace("profile-root", "profile-status"), &jar, true).await;
    let saved = rows(&b).await;
    finish(b).await;
    fragment(&token, FAILED);
    fragment(&profile, ERROR);
    cleanup(&token, true);
    cleanup(&profile, true);
    assert!(saved.is_empty());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn one_browser_issues_once_and_a_new_owner_cannot_inherit_its_callback() {
    let mock = Mock::new().await;
    let (mut b, jar, q) = login_start(&mock, true).await;
    let (other, _, _) = b.f.user("user").await;
    link(&b).await;
    let (one, two) = tokio::join!(callback(&b, &q, &jar, true), callback(&b, &q, &jar, true));
    b.f.db.execute("UPDATE public.auth_identities SET user_id=$2 WHERE user_id=$1 AND provider_type='linuxdo'",&[&b.id,&other]).await.unwrap();
    let changed = callback(&b, &q, &jar, true).await;
    let saved = rows(&b).await;
    let unexpected =
        b.f.db
            .execute(
                "DELETE FROM public.pending_auth_sessions WHERE target_user_id=$1",
                &[&other],
            )
            .await
            .unwrap();
    finish(b).await;
    let (win, lose) = if one
        .headers
        .get(LOCATION)
        .is_some_and(|v| v == "/auth/linuxdo/callback")
    {
        (one, two)
    } else {
        (two, one)
    };
    let token = issued(&win, true);
    assert_eq!(saved.len(), 1);
    assert!(saved[0].get::<_, String>(0) == token);
    assert_eq!(unexpected, 0);
    for r in [lose, changed] {
        fragment(&r, LOGIN_FAILURE);
        cleanup(&r, true);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn owner_and_identity_locks_are_bounded_and_retry_needs_a_new_request() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
    let mut blocked = Vec::new();
    for sql in [
        "SELECT id FROM public.users WHERE id=$1 FOR UPDATE",
        "SELECT id FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo' FOR UPDATE",
    ] {
        b.f.db.batch_execute("BEGIN").await.unwrap();
        b.f.db.query_one(sql, &[&b.id]).await.unwrap();
        blocked.push(timeout(Duration::from_secs(3), callback(&b, &q, &jar, true)).await);
        b.f.db.batch_execute("ROLLBACK").await.unwrap();
    }
    let saved = rows(&b).await;
    let success = callback(&b, &q, &jar, true).await;
    finish(b).await;
    assert!(saved.is_empty());
    for reply in blocked {
        let r = reply.unwrap();
        fragment(&r, LOGIN_FAILURE);
        cleanup(&r, true);
    }
    issued(&success, true);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_login_receipt_is_not_authority_to_confirm_a_binding() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
    let result = callback(&b, &q, &jar, true).await;
    let token = cookies(&result, true).remove(SESSION).unwrap_or_default();
    let pair = |browser: &str| {
        format!(
            "{SESSION}={}; {BROWSER}={}",
            B64.encode(&token),
            B64.encode(browser)
        )
    };
    let raw = pair(&jar[BROWSER]);
    let before = snapshot(&b).await;
    let mismatch = confirmation::post(&b.app, &pair("other"), "{}").await;
    let mut replies = Vec::new();
    for body in [
        "{}",
        r#"{"adopt_display_name":false,"adopt_avatar":false}"#,
        r#"{"adopt_display_name":true,"adopt_avatar":false}"#,
    ] {
        replies.push(confirmation::post(&b.app, &raw, body).await);
    }
    let after = snapshot(&b).await;
    let intact:bool=b.f.db.query_one("SELECT EXISTS(SELECT 1 FROM public.pending_auth_sessions s
        JOIN public.auth_identities i ON i.user_id=s.target_user_id AND i.provider_subject=s.provider_subject
        WHERE s.target_user_id=$1 AND s.intent='login' AND s.consumed_at IS NULL AND i.verified_at IS NULL
        AND NOT EXISTS(SELECT 1 FROM public.identity_adoption_decisions d WHERE d.pending_auth_session_id=s.id))",&[&b.id]).await.unwrap().get(0);
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let logout = store.consume_pending_logout(&token, &jar[BROWSER]).await;
    let consumed = confirmation::post(&b.app, &raw, "{}").await;
    let replay = callback(&b, &q, &jar, true).await;
    finish(b).await;
    issued(&result, true);
    assert_eq!(before, after);
    assert!(intact && logout.unwrap());
    assert_eq!(mismatch.status, StatusCode::UNAUTHORIZED);
    let value: Value = serde_json::from_slice(&mismatch.body).unwrap();
    assert_eq!(value["reason"], "PENDING_AUTH_BROWSER_MISMATCH");
    for r in replies {
        rejected(
            &r,
            501,
            Some("PENDING_AUTH_COMPLETION_UNSUPPORTED"),
            "pending OAuth completion is not yet supported",
        );
        assert!(!r.headers.contains_key(SET_COOKIE));
    }
    assert_eq!(consumed.status, StatusCode::UNAUTHORIZED);
    let value: Value = serde_json::from_slice(&consumed.body).unwrap();
    assert_eq!(value["reason"], "PENDING_AUTH_SESSION_CONSUMED");
    fragment(&replay, LOGIN_FAILURE);
    cleanup(&replay, true);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_removed_link_is_rechecked_after_waiting_on_its_user() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.users WHERE id=$1 FOR UPDATE",
            &[&b.id],
        )
        .await
        .unwrap();
    // Release only when the callback is actually waiting on this test transaction.
    let unlink = async {
        let waiting = timeout(Duration::from_secs(3), async {
            loop {
                let blocked: bool =
                    b.f.db
                        .query_one(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks
                    WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                            &[],
                        )
                        .await
                        .unwrap()
                        .get(0);
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        b.f.db
            .execute(
                "DELETE FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo'",
                &[&b.id],
            )
            .await
            .unwrap();
        b.f.db.batch_execute("COMMIT").await.unwrap();
        waiting
    };
    let (result, waiting) = tokio::join!(callback(&b, &q, &jar, true), unlink);
    let saved = rows(&b).await;
    finish(b).await;
    waiting.expect("callback never waited for the synthetic owner");
    fragment(&result, LOGIN_FAILURE);
    cleanup(&result, true);
    assert!(saved.is_empty());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn login_matches_go_status_trim_and_case_without_changing_the_stored_value() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    link(&b).await;
    b.f.db
        .execute(
            "UPDATE public.users SET status=$2 WHERE id=$1",
            &[&b.id, &"\u{3000}AcTiVe\t"],
        )
        .await
        .unwrap();
    let before = snapshot(&b).await;
    let result = callback(&b, &q, &jar, true).await;
    let after = snapshot(&b).await;
    finish(b).await;
    issued(&result, true);
    assert_eq!(after, (before.0, before.1 + 1, before.2));
}

#[path = "linuxdo_login_check.rs"]
mod eligibility;

#[path = "linuxdo_login_complete.rs"]
mod completion;

#[path = "linuxdo_unlinked.rs"]
mod unlinked;
