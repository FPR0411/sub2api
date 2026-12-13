//! Default completion only: no edits, no first-bind reward, no live provider.
use super::confirmation::{cleared, post};
use super::*;

fn enabled(mock: &Mock) -> crate::RuntimeConfig {
    let mut cfg = config(mock);
    cfg.linuxdo_connect.local_login_fixture = true;
    cfg
}
async fn ready(mock: &Mock, totp: bool) -> (Binding, String) {
    let (b, jar, q) = configured_login(enabled(mock)).await;
    link(&b).await;
    b.set("auth_source_default_linuxdo_grant_on_first_bind", "true")
        .await;
    if totp {
        b.set("totp_enabled", "true").await;
        b.f.db
            .execute(
                "UPDATE public.users SET totp_enabled=true WHERE id=$1",
                &[&b.id],
            )
            .await
            .unwrap();
    }
    let r = callback(&b, &q, &jar, true).await;
    let raw = format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(issued(&r, true)),
        B64.encode(&jar[BROWSER])
    );
    (b, raw)
}
fn body(r: &Reply) -> Value {
    serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}
fn completed(r: &Reply) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(LOCATION));
    cleared(r);
    let v = body(r);
    let d = &v["data"];
    assert!(v["code"] == 0 && v["message"] == "success");
    assert!(
        d["access_token"]
            .as_str()
            .is_some_and(|s| s.split('.').count() == 3)
    );
    assert!(
        d["refresh_token"]
            .as_str()
            .is_some_and(|s| s.starts_with("rt_") && s.len() == 67)
    );
    assert!(d["expires_in"] == 86400 && d["token_type"] == "Bearer" && d["redirect"] == "/usage");
    assert!(d["suggested_display_name"] == "linuxdo_A-1_x" && d.as_object().unwrap().len() == 6);
}
fn denied(r: &Reply, status: u16, reason: &str) {
    assert_eq!(r.status.as_u16(), status);
    let v = body(r);
    assert!(v["reason"] == reason && v.get("data").is_none());
    assert_eq!(r.headers["cache-control"], "no-store");
    if status == 501 {
        assert!(!r.headers.contains_key(SET_COOKIE));
    } else {
        cleared(r);
    }
}
async fn persisted(b: &Binding) -> bool {
    b.f.db.query_one("SELECT EXISTS(SELECT 1 FROM public.pending_auth_sessions s
        JOIN public.users u ON u.id=s.target_user_id
        JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
        JOIN public.auth_identities i ON i.id=d.identity_id AND i.user_id=u.id
        WHERE u.id=$1 AND s.consumed_at IS NOT NULL AND s.intent='login'
          AND s.local_flow_state->'completion_response'='{\"redirect\":\"/usage\"}'::jsonb
          AND NOT d.adopt_display_name AND NOT d.adopt_avatar
          AND i.provider_subject='A-1_x' AND i.metadata->>'keep'='true'
          AND i.metadata @> s.upstream_identity_claims AND i.verified_at IS NULL
          AND u.last_login_at IS NOT NULL AND u.last_active_at IS NOT NULL
          AND u.username='panel-user-0' AND u.balance=12.5 AND u.concurrency=4
          AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants WHERE user_id=u.id AND provider_type='linuxdo'))",&[&b.id]).await.unwrap().get(0)
}
async fn unchanged(b: &Binding) -> bool {
    b.f.db
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM public.pending_auth_sessions s
        JOIN public.users u ON u.id=s.target_user_id JOIN public.auth_identities i ON i.user_id=u.id
        WHERE u.id=$1 AND s.consumed_at IS NULL AND u.last_login_at IS NULL
          AND i.provider_type='linuxdo' AND i.metadata='{\"keep\":true}'::jsonb)",
            &[&b.id],
        )
        .await
        .unwrap()
        .get(0)
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn default_completion_returns_a_working_pair_without_profile_edits() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, false).await;
    b.set("session_binding_enabled", "true").await;
    let reply = post(&b.app, &raw, "{}").await;
    let v = body(&reply);
    let token = v["data"]["access_token"].as_str().unwrap_or_default();
    let me =
        crate::router_json_request(b.app.clone(), "GET", "/api/v1/auth/me", token, json!({})).await;
    let refresh = crate::router_json_request(
        b.app.clone(),
        "POST",
        "/api/v1/auth/refresh",
        "",
        json!({"refresh_token":v["data"]["refresh_token"]}),
    )
    .await;
    let saved = persisted(&b).await;
    let id = b.id;
    finish(b).await;
    completed(&reply);
    assert!(saved);
    assert!(me.0 == StatusCode::OK && me.1["data"]["id"] == id && me.1["data"]["role"] == "user");
    assert!(
        refresh.0 == StatusCode::OK
            && refresh.1["data"]["refresh_token"] != v["data"]["refresh_token"]
    );
    assert_eq!(mock.log.lock().unwrap().len(), 2);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn two_completions_have_one_winner_and_one_consumed_response() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, false).await;
    let (a, z) = tokio::join!(post(&b.app, &raw, "{}"), post(&b.app, &raw, ""));
    let later = post(&b.app, &raw, "{}").await;
    let saved = persisted(&b).await;
    finish(b).await;
    let (winner, other) = if a.status == StatusCode::OK {
        (a, z)
    } else {
        (z, a)
    };
    completed(&winner);
    assert!(saved);
    for r in [other, later] {
        denied(&r, 401, "PENDING_AUTH_SESSION_CONSUMED");
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn conflicting_decision_rolls_back_metadata_and_can_be_retried_after_repair() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, false).await;
    b.f.db.execute("INSERT INTO public.identity_adoption_decisions(pending_auth_session_id,adopt_display_name,adopt_avatar) SELECT id,true,false FROM public.pending_auth_sessions WHERE target_user_id=$1",&[&b.id]).await.unwrap();
    let conflict = post(&b.app, &raw, "{}").await;
    let intact = unchanged(&b).await;
    b.f.db.execute("DELETE FROM public.identity_adoption_decisions d USING public.pending_auth_sessions s WHERE d.pending_auth_session_id=s.id AND s.target_user_id=$1",&[&b.id]).await.unwrap();
    let retry = post(&b.app, &raw, "{}").await;
    finish(b).await;
    denied(&conflict, 503, "SERVICE_UNAVAILABLE");
    assert!(intact);
    completed(&retry);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_requested_avatar_or_another_instance_cannot_finish_the_login() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, false).await;
    let foreign = crate::application(enabled(&mock)).unwrap();
    let unknown = post(&foreign, &raw, "{}").await;
    let choices = post(
        &b.app,
        &raw,
        r#"{"adopt_display_name":true,"adopt_avatar":true}"#,
    )
    .await;
    let intact = unchanged(&b).await;
    let ok = post(&b.app, &raw, "{}").await;
    finish(b).await;
    for r in [unknown, choices] {
        denied(&r, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
    }
    assert!(intact);
    completed(&ok);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn user_with_two_factor_enabled_never_takes_the_default_path() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, true).await;
    let blocked = post(&b.app, &raw, "{}").await;
    let intact = unchanged(&b).await;
    finish(b).await;
    denied(&blocked, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
    assert!(intact);
}

#[test]
fn completion_cannot_be_enabled_by_json_or_without_the_private_pending_fixture() {
    let value = json!({"linuxdo_connect":{"local_login_fixture":true}});
    assert!(crate::RuntimeConfig::from_json(value.to_string().as_bytes()).is_err());
    let mut cfg = crate::panel_config();
    cfg.linuxdo_connect.local_login_fixture = true;
    assert!(cfg.validate().is_err());
}
async fn wait_for_block(b: &Binding) -> bool {
    timeout(Duration::from_secs(2), async {
        loop {
            let blocked: bool =
                b.f.db
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted
                AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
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
    .await
    .is_ok()
}
async fn lock_user(b: &Binding) {
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.users WHERE id=$1 FOR UPDATE",
            &[&b.id],
        )
        .await
        .unwrap();
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changes_while_waiting_on_the_owner_are_rechecked_in_the_write() {
    let mock = Mock::new().await;
    for (sql, status, reason) in [
        (
            "UPDATE public.users SET status='disabled' WHERE id=$1",
            403,
            "USER_NOT_ACTIVE",
        ),
        (
            "UPDATE public.settings SET value='true' WHERE key='backend_mode_enabled' AND $1::bigint>0",
            403,
            "BACKEND_MODE_ADMIN_ONLY",
        ),
        (
            "DELETE FROM public.auth_identities WHERE provider_type='linuxdo' AND user_id=$1",
            404,
            "PENDING_AUTH_SESSION_NOT_FOUND",
        ),
    ] {
        let (b, raw) = ready(&mock, false).await;
        lock_user(&b).await;
        let change = async {
            let waiting = wait_for_block(&b).await;
            let changed = b.f.db.execute(sql, &[&b.id]).await.unwrap();
            b.f.db.batch_execute("COMMIT").await.unwrap();
            waiting && changed == 1
        };
        let (r, blocked) = tokio::join!(post(&b.app, &raw, "{}"), change);
        let intact = rows(&b).await.len() == 1 && !persisted(&b).await;
        let clean:bool=b.f.db.query_one("SELECT consumed_at IS NULL AND NOT EXISTS
             (SELECT 1 FROM public.identity_adoption_decisions d WHERE d.pending_auth_session_id=s.id)
             FROM public.pending_auth_sessions s WHERE target_user_id=$1",&[&b.id]).await.unwrap().get(0);
        finish(b).await;
        assert!(blocked && intact && clean);
        denied(&r, status, reason);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn logout_commits_while_completion_waits_and_no_credentials_are_returned() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, false).await;
    let pending = rows(&b).await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    lock_user(&b).await;
    let logout = async {
        let waiting = wait_for_block(&b).await;
        let out = store
            .consume_pending_logout(pending[0].get(0), pending[0].get(1))
            .await;
        b.f.db.batch_execute("ROLLBACK").await.unwrap();
        waiting && out.unwrap()
    };
    let (r, won) = tokio::join!(post(&b.app, &raw, "{}"), logout);
    let clean:bool=b.f.db.query_one("SELECT i.metadata='{\"keep\":true}' AND u.last_login_at IS NULL FROM public.users u
        JOIN public.auth_identities i ON i.user_id=u.id WHERE u.id=$1 AND i.provider_type='linuxdo'",&[&b.id]).await.unwrap().get(0);
    finish(b).await;
    assert!(won && clean);
    denied(&r, 401, "PENDING_AUTH_SESSION_CONSUMED");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancelling_before_commit_drops_the_pending_write_and_allows_explicit_retry() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, false).await;
    block_decision(&b).await;
    let insert_wait = async {
        if !wait_for_block(&b).await {
            return false;
        }
        b.f.db.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
            AND pg_backend_pid()=ANY(pg_blocking_pids(pid)) AND query LIKE 'INSERT INTO public.identity_adoption_decisions%')",&[])
            .await.unwrap().get::<_,bool>(0)
    };
    let interrupted = tokio::select! {
        blocked=insert_wait=>blocked,
        _=post(&b.app,&raw,"{}")=>false,
    };
    b.f.db.batch_execute("COMMIT").await.unwrap();
    let clean = unchanged(&b).await;
    let retry = post(&b.app, &raw, "{}").await;
    finish(b).await;
    assert!(interrupted && clean);
    completed(&retry);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn absent_policy_never_means_binding_is_disabled() {
    let mock = Mock::new().await;
    let (b, raw) = ready(&mock, false).await;
    b.f.db
        .execute(
            "DELETE FROM public.settings WHERE key='session_binding_enabled'",
            &[],
        )
        .await
        .unwrap();
    let failed = post(&b.app, &raw, "{}").await;
    let clean = unchanged(&b).await;
    b.set("session_binding_enabled", "true").await;
    let retry = post(&b.app, &raw, "{}").await;
    finish(b).await;
    denied(&failed, 503, "SERVICE_UNAVAILABLE");
    assert!(clean);
    completed(&retry);
}

async fn block_decision(b: &Binding) {
    // Delete a conflicting decision without committing. This holds only the
    // child row, so the write must reach INSERT after reserving capacity.
    b.f.db.execute("INSERT INTO public.identity_adoption_decisions(pending_auth_session_id,adopt_display_name,adopt_avatar)
             SELECT id,true,false FROM public.pending_auth_sessions WHERE target_user_id=$1",&[&b.id]).await.unwrap();
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .execute(
            "DELETE FROM public.identity_adoption_decisions d USING public.pending_auth_sessions s
        WHERE d.pending_auth_session_id=s.id AND s.target_user_id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn uncertain_write_discards_preparation_and_never_retries_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sub2api_store::profile::{
        LinuxDoFixtureIntent, PendingExchange, PendingLinuxDoFixture, ProfileError,
    };
    struct Reserved<'a>(&'a AtomicUsize);
    impl Drop for Reserved<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let mock = Mock::new().await;
    let (b, jar, _) = configured_login(enabled(&mock)).await;
    link(&b).await;
    let store = crate::LocalStore::new_local(
        crate::pg(),
        crate::StoreLimits {
            connections: 1,
            operation_timeout: Duration::from_millis(350),
            ..Default::default()
        },
    )
    .unwrap();
    let mut claims = fixture_claims();
    claims["subject"] = json!("A-1_x");
    claims["email"] = json!("linuxdo-A-1_x@linuxdo-connect.invalid");
    let token = token_for(&b, "held-login");
    let browser = &jar[BROWSER];
    let receipt = store
        .create_linuxdo_fixture_session(PendingLinuxDoFixture {
            intent: LinuxDoFixtureIntent::Login,
            token: &token,
            browser,
            claims: &claims,
            redirect: "/usage",
            promo: None,
        })
        .await
        .unwrap();
    let unavailable = store
        .complete_linuxdo_fixture_login(
            receipt,
            &token,
            browser,
            Default::default(),
            |_, _, _, _, _| None::<()>,
        )
        .await;
    let untouched = unchanged(&b).await;
    block_decision(&b).await;
    let drops = AtomicUsize::new(0);
    let failed = store
        .complete_linuxdo_fixture_login(
            receipt,
            &token,
            browser,
            Default::default(),
            |_, _, _, _, _| Some(Reserved(&drops)),
        )
        .await;
    b.f.db.batch_execute("COMMIT").await.unwrap();
    let checked = store.inspect_linuxdo_login(receipt, &token, browser).await;
    let clean = unchanged(&b).await;
    finish(b).await;
    assert!(unavailable.is_err() && untouched);
    assert!(matches!(failed, Err(ProfileError::OutcomeUnknown)));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(matches!(checked, Ok(PendingExchange::LoginEligible)) && clean);
}

#[path = "linuxdo_login_choices.rs"]
mod choices;
