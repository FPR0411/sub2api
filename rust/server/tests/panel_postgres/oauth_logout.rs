//! Browser logout uses the baseline's two raw-base64url cookies, not a JWT.
use super::{Binding, LOGOUT, Reply, SET_COOKIE, StatusCode, Value, call, json};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::collections::BTreeSet;

pub(super) const SESSION: &str = "oauth_pending_session";
pub(super) const BROWSER: &str = "oauth_pending_browser_session";

pub(super) fn encoded(name: &str, value: &str) -> String {
    format!("{name}={}", URL_SAFE_NO_PAD.encode(value))
}
pub(super) fn pair(token: &str, key: &str) -> String {
    format!("{}; {}", encoded(SESSION, token), encoded(BROWSER, key))
}
async fn logout(b: &Binding, cookies: &[&str]) -> Reply {
    call(b, LOGOUT, "", &[], cookies, String::new()).await
}
fn ok(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::OK);
    let value: Value = serde_json::from_slice(&reply.body).unwrap();
    assert!(
        value == json!({"code":0,"message":"success","data":{"message":"Logged out successfully"}})
    );
}
fn cleared(reply: &Reply, secure: bool) {
    let mut expected = BTreeSet::new();
    for (path, names) in [
        (
            "",
            "oauth_pending_session oauth_pending_browser_session oauth_bind_access_token",
        ),
        (
            "/linuxdo",
            "linuxdo_oauth_state linuxdo_oauth_verifier linuxdo_oauth_redirect linuxdo_oauth_intent linuxdo_oauth_bind_user",
        ),
        (
            "/oidc",
            "oidc_oauth_state oidc_oauth_verifier oidc_oauth_redirect oidc_oauth_nonce oidc_oauth_intent oidc_oauth_bind_user",
        ),
        (
            "/wechat",
            "wechat_oauth_state wechat_oauth_redirect wechat_oauth_intent wechat_oauth_mode wechat_oauth_bind_user",
        ),
        (
            "/wechat/payment",
            "wechat_payment_oauth_state wechat_payment_oauth_redirect wechat_payment_oauth_context wechat_payment_oauth_scope",
        ),
    ] {
        for name in names.split_whitespace() {
            expected.insert(format!(
                "{name}=; Path=/api/v1/auth/oauth{path}; Max-Age=0; HttpOnly{}; SameSite=Lax",
                if secure { "; Secure" } else { "" }
            ));
        }
    }
    assert_eq!(reply.headers.get_all(SET_COOKIE).iter().count(), 23);
    for header in reply.headers.get_all(SET_COOKIE) {
        assert!(header.is_sensitive());
        assert!(
            expected.remove(header.to_str().unwrap()),
            "unexpected deletion, duplicate or scope mismatch"
        );
    }
    assert!(expected.is_empty());
}

pub(super) struct Pending {
    pub(super) id: i64,
    pub(super) token: String,
}
impl Pending {
    pub(super) async fn new(b: &Binding, label: &str, key: &str) -> Self {
        let token = format!("{}-logout-{label}", b.f.prefix);
        let id = b.f.db.query_one(
            "INSERT INTO public.pending_auth_sessions(session_token,intent,provider_type,provider_key,provider_subject,
               target_user_id,browser_session_key,completion_code_hash,completion_code_expires_at,expires_at,
               local_flow_state,upstream_identity_claims,updated_at)
             VALUES($1,'login','oidc','fixture','synthetic',$2,$3,'fixture',now()+interval '5 minutes',now()+interval '10 minutes',
               '{\"other\":7,\"completion_response\":{\"access_token\":\"a\",\"refresh_token\":\"r\",\"token_type\":\"t\",\"expires_in\":123,\"note\":{\"keep\":true}}}',
               '{\"keep\":42}',now()-interval '1 day') RETURNING id",
            &[&token, &b.id, &key],
        ).await.unwrap().get(0);
        Self { id, token }
    }
    pub(super) async fn version(&self, b: &Binding) -> String {
        b.f.db
            .query_one(
                "SELECT xmin::text FROM public.pending_auth_sessions WHERE id=$1",
                &[&self.id],
            )
            .await
            .unwrap()
            .get(0)
    }
    pub(super) async fn consumed(&self, b: &Binding) -> bool {
        b.f.db
            .query_one(
                "SELECT consumed_at IS NOT NULL FROM public.pending_auth_sessions WHERE id=$1",
                &[&self.id],
            )
            .await
            .unwrap()
            .get(0)
    }
    pub(super) async fn remove(&self, b: &Binding) {
        b.f.db
            .execute(
                "DELETE FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2",
                &[&self.id, &self.token],
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn logout_deletes_all_23_cookies_at_their_original_paths_even_without_input() {
    let b = Binding::new().await;
    let bare = logout(&b, &[]).await;
    let secure = call(
        &b,
        LOGOUT,
        "",
        &["https"],
        &[
            "wechat_payment_oauth_context=test; oidc_oauth_state=test",
            "linuxdo_oauth_redirect=test; wechat_oauth_mode=mp",
        ],
        "not json".into(),
    )
    .await;
    b.finish().await;
    for (reply, tls) in [(bare, false), (secure, true)] {
        ok(&reply);
        cleared(&reply, tls);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn matching_pair_consumes_only_its_row_scrubs_credentials_and_revokes_refresh() {
    let b = Binding::writer(false).await;
    let login = b.password_login().await;
    let p = Pending::new(&b, "selected", "browser").await;
    let other = Pending::new(&b, "other", "browser").await;
    let untouched = other.version(&b).await;
    let first = encoded(SESSION, &format!(" {} ", p.token));
    let second = format!(
        "theme=dark; {BROWSER}=\"{}\"",
        URL_SAFE_NO_PAD.encode(" browser ")
    );
    let reply = call(
        &b,
        LOGOUT,
        "",
        &[],
        &[&first, &second],
        json!({"refresh_token":login.1["data"]["refresh_token"]}).to_string(),
    )
    .await;
    let clean: bool = b.f.db.query_one(
        "SELECT consumed_at IS NOT NULL AND updated_at>now()-interval '1 hour'
          AND completion_code_hash='' AND completion_code_expires_at IS NULL
          AND local_flow_state='{\"other\":7,\"completion_response\":{\"note\":{\"keep\":true}}}'::jsonb
          AND upstream_identity_claims='{\"keep\":42}'::jsonb AND browser_session_key='browser' AND target_user_id=$2
         FROM public.pending_auth_sessions WHERE id=$1",
        &[&p.id, &b.id],
    ).await.unwrap().get(0);
    let version = p.version(&b).await;
    let repeat = logout(&b, &[&pair(&p.token, "browser")]).await;
    let after = p.version(&b).await;
    let untouched_after = other.version(&b).await;
    let refresh = b.refresh_after(&login.1).await;
    p.remove(&b).await;
    other.remove(&b).await;
    b.finish().await;
    assert!(
        clean,
        "pending row or completion credentials were not finalized"
    );
    assert_eq!(version, after, "replay rewrote a consumed session");
    assert_eq!(untouched, untouched_after);
    assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh.1["reason"], "REFRESH_TOKEN_INVALID");
    for result in [reply, repeat] {
        ok(&result);
        cleared(&result, false);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn invalid_missing_mismatched_and_duplicate_cookie_pairs_cannot_consume() {
    let b = Binding::new().await;
    let p = Pending::new(&b, "protected", "browser").await;
    let before = p.version(&b).await;
    let session = encoded(SESSION, &p.token);
    let browser = encoded(BROWSER, "browser");
    let mut results = Vec::new();
    for c in [
        session.clone(),
        browser.clone(),
        pair(&p.token, ""),
        pair(&p.token, "wrong"),
        pair("missing", "browser"),
        format!("{session}; {BROWSER}=%%%"),
        format!("{SESSION}=%%%; {browser}"),
        format!("{session}; {browser}="),
        // Decodes to the matching key after trimming, but exceeds the wire budget.
        pair(&p.token, &format!("{}browser", " ".repeat(3072))),
        format!(
            "{session}; {BROWSER}={}",
            URL_SAFE_NO_PAD.encode(b"browser\0")
        ),
        format!("{}; {session}; {browser}", encoded(SESSION, "other")),
    ] {
        results.push(logout(&b, &[&c]).await);
    }
    results.push(
        logout(
            &b,
            &[&encoded(BROWSER, "another"), &pair(&p.token, "browser")],
        )
        .await,
    );
    let after = p.version(&b).await;
    p.remove(&b).await;
    b.finish().await;
    assert_eq!(before, after);
    for result in results {
        ok(&result);
        cleared(&result, false);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn either_deadline_or_previous_consumption_prevents_a_write() {
    let b = Binding::new().await;
    let mut results = Vec::new();
    for (label, column) in [
        ("session", "expires_at"),
        ("code", "completion_code_expires_at"),
        ("used", "consumed_at"),
    ] {
        let p = Pending::new(&b, label, "key").await;
        let sql = format!(
            "UPDATE public.pending_auth_sessions SET {column}=now()-interval '1 hour' WHERE id=$1"
        );
        b.f.db.execute(&sql, &[&p.id]).await.unwrap();
        let before = p.version(&b).await;
        let response = logout(&b, &[&pair(&p.token, "key")]).await;
        results.push((before, p.version(&b).await, response));
        p.remove(&b).await;
    }
    b.finish().await;
    for (before, after, response) in results {
        assert_eq!(before, after);
        ok(&response);
        cleared(&response, false);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn legacy_keyless_session_still_needs_both_cookies_and_keeps_non_object_state() {
    let b = Binding::new().await;
    let p = Pending::new(&b, "legacy", "").await;
    b.f.db
        .execute(
            "UPDATE public.pending_auth_sessions SET completion_code_expires_at=NULL,
          local_flow_state='{\"completion_response\":[1,2,3],\"other\":true}' WHERE id=$1",
            &[&p.id],
        )
        .await
        .unwrap();
    let missing = logout(&b, &[&encoded(SESSION, &p.token)]).await;
    let premature = p.consumed(&b).await;
    let done = logout(&b, &[&pair(&p.token, "present")]).await;
    let clean: bool = b.f.db.query_one("SELECT consumed_at IS NOT NULL AND completion_code_hash='' AND
        local_flow_state='{\"completion_response\":[1,2,3],\"other\":true}'::jsonb FROM public.pending_auth_sessions WHERE id=$1",
        &[&p.id],
    ).await.unwrap().get(0);
    p.remove(&b).await;
    b.finish().await;
    assert!(!premature);
    assert!(
        clean,
        "legacy keyless row not consumed or opaque state changed"
    );
    ok(&missing);
    ok(&done);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn parallel_logout_consumers_have_exactly_one_winner() {
    let b = Binding::new().await;
    let p = Pending::new(&b, "parallel", "key").await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let (one, two, three) = tokio::join!(
        store.consume_pending_logout(&p.token, "key"),
        store.consume_pending_logout(&p.token, "key"),
        store.consume_pending_logout(&p.token, "key")
    );
    let consumed = p.consumed(&b).await;
    let replay = store.consume_pending_logout(&p.token, "key").await;
    p.remove(&b).await;
    b.finish().await;
    let outcomes = [one.unwrap(), two.unwrap(), three.unwrap()];
    assert_eq!(outcomes.into_iter().filter(|r| *r).count(), 1);
    assert!(consumed);
    assert!(!replay.unwrap());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_browser_key_while_waiting_cannot_consume_another_browsers_session() {
    use std::time::Duration;
    let mut b = Binding::new().await;
    let p = Pending::new(&b, "rekey", "initial").await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let tx = b.f.db.transaction().await.unwrap();
    tx.execute(
        "UPDATE public.pending_auth_sessions SET browser_session_key='replacement' WHERE id=$1",
        &[&p.id],
    )
    .await
    .unwrap();
    let commit_after_wait = async {
        let waiting = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let blocked: bool = tx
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
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();
        tx.commit().await.unwrap();
        waiting
    };
    let (observed, old) = tokio::join!(
        commit_after_wait,
        store.consume_pending_logout(&p.token, "initial")
    );
    let before = p.consumed(&b).await;
    let new = store.consume_pending_logout(&p.token, "replacement").await;
    p.remove(&b).await;
    b.finish().await;
    assert!(observed, "no row lock contention was observed");
    assert!(!old.unwrap());
    assert!(!before);
    assert!(new.unwrap());
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn pending_row_lock_cannot_block_local_revocation_or_browser_cleanup() {
    let b = Binding::writer(false).await;
    let login = b.password_login().await;
    let p = Pending::new(&b, "locked", "key").await;
    let cookies = pair(&p.token, "key");
    let payload = json!({"refresh_token":login.1["data"]["refresh_token"]}).to_string();
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.pending_auth_sessions WHERE id=$1 FOR UPDATE",
            &[&p.id],
        )
        .await
        .unwrap();
    let blocked = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        call(&b, LOGOUT, "", &[], &[&cookies], payload),
    )
    .await;
    b.f.db.batch_execute("ROLLBACK").await.unwrap();
    let changed = p.consumed(&b).await;
    let refresh = b.refresh_after(&login.1).await;
    let retry = logout(&b, &[&cookies]).await;
    let done = p.consumed(&b).await;
    p.remove(&b).await;
    b.finish().await;
    let reply = blocked.expect("pending write exceeded logout lock budget");
    ok(&reply);
    cleared(&reply, false);
    assert!(!changed);
    assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh.1["reason"], "REFRESH_TOKEN_INVALID");
    ok(&retry);
    assert!(done);
}
