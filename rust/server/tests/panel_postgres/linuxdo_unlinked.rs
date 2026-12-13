//! A choice is not an authenticated owner. Exercise both fixture switches.
use super::confirmation::{cleared, post};
use super::*;
const FORCE: &str = "force_email_on_third_party_signup";
const VERIFY: &str = "email_verify_enabled";
const EDITS: &str = r#"{"adopt_display_name":true,"adopt_avatar":true,"target_user_id":1,"step":"","email":"ignored"}"#;
async fn start_choice(mock: &Mock) -> (Binding, Jar, String) {
    let mut cfg = config(mock);
    cfg.linuxdo_connect.local_login_fixture = true;
    configured_login(cfg).await
}
fn matched(b: &Binding, q: &str) -> String {
    q.replace(
        "profile-root",
        &format!("profile-compat-{}", b.email.split_once('@').unwrap().0),
    )
}
async fn no_pending(b: &Binding, jar: &Jar) -> bool {
    b.f.db.query_one(
        "SELECT NOT EXISTS(SELECT 1 FROM public.pending_auth_sessions WHERE browser_session_key=$1)",
        &[&jar[BROWSER]],
    ).await.unwrap().get(0)
}
async fn clean(b: Binding, jar: &Jar) {
    // A no-match flow deliberately has no target, so clean up by this test's browser.
    b.f.db.execute(
        "DELETE FROM public.pending_auth_sessions WHERE browser_session_key=$1 AND provider_type='linuxdo'",
        &[&jar[BROWSER]],
    ).await.unwrap();
    finish(b).await;
}
async fn handoff(b: Binding, jar: &Jar, q: &str) -> (Binding, String, String) {
    let reply = callback(&b, q, jar, true).await;
    if reply.status != StatusCode::FOUND
        || !reply
            .headers
            .get(LOCATION)
            .is_some_and(|v| v == "/auth/linuxdo/callback")
    {
        clean(b, jar).await;
        assert_eq!(reply.status, StatusCode::FOUND);
        panic!("expected pending choice callback");
    }
    let token = issued(&reply, true);
    let raw = format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(&token),
        B64.encode(&jar[BROWSER])
    );
    (b, token, raw)
}
fn page(r: &Reply, expected: &Value) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(SET_COOKIE) && !r.headers.contains_key(LOCATION));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v == json!({"code":0,"message":"success","data":expected}));
}
async fn stored(
    b: &Binding,
    token: &str,
    target: Option<i64>,
    resolved: &str,
    expected: &Value,
) -> bool {
    let mut data = expected.clone();
    data.as_object_mut()
        .unwrap()
        .remove("suggested_display_name");
    data.as_object_mut().unwrap().remove("suggested_avatar_url");
    let flow = json!({"completion_response":data,"promo_code":"trial"}).to_string();
    b.f.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.pending_auth_sessions s WHERE s.session_token=$1
           AND s.intent='login' AND s.target_user_id IS NOT DISTINCT FROM $2::bigint AND s.resolved_email=$3 AND s.provider_subject='A-1_x'
           AND s.expires_at-s.created_at=interval '15 minutes' AND s.consumed_at IS NULL AND s.local_flow_state=$4::text::jsonb
           AND s.registration_password_hash='' AND s.email_verified_at IS NULL AND s.password_verified_at IS NULL AND s.totp_verified_at IS NULL
           AND NOT EXISTS(SELECT 1 FROM public.identity_adoption_decisions WHERE pending_auth_session_id=s.id)
           AND NOT EXISTS(SELECT 1 FROM public.auth_identities WHERE provider_type='linuxdo' AND provider_key='linuxdo' AND provider_subject=s.provider_subject)
           AND EXISTS(SELECT 1 FROM public.users u WHERE u.id=$5 AND u.last_login_at IS NULL AND u.username='panel-user-0'
             AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants WHERE user_id=u.id)))",
        &[&token, &target, &resolved, &flow, &b.id],
    ).await.unwrap().get(0)
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn verification_and_force_email_require_creation_without_a_target() {
    for (verify, force) in [(true, false), (false, true), (true, true)] {
        let mock = Mock::new().await;
        let (b, jar, q) = start_choice(&mock).await;
        b.set(VERIFY, &verify.to_string()).await;
        b.set(FORCE, &force.to_string()).await;
        let (b, token, raw) = handoff(b, &jar, &q).await;
        let expected = json!({
            "step":"create_account_required","adoption_required":true,"redirect":"/usage",
            "existing_account_email":"","existing_account_bindable":false,"create_account_allowed":true,
            "force_email_on_signup":true,"email_binding_required":true,"compat_email":"existing@example.invalid",
            "choice_reason":if verify { "email_verification_required" } else { "force_email_on_signup" },
            "suggested_display_name":"linuxdo_A-1_x"
        });
        let a = post(&b.app, &raw, "{}").await;
        let d = post(&b.app, &raw, EDITS).await;
        let ok = stored(&b, &token, None, "", &expected).await;
        clean(b, &jar).await;
        page(&a, &expected);
        page(&d, &expected);
        assert!(ok);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn compatibility_match_only_suggests_an_account_even_with_both_flags() {
    for force in [false, true] {
        let mock = Mock::new().await;
        let (b, jar, q) = start_choice(&mock).await;
        let q = matched(&b, &q);
        b.set(VERIFY, &force.to_string()).await;
        b.set(FORCE, &force.to_string()).await;
        let (b, token, raw) = handoff(b, &jar, &q).await;
        let expected = json!({
            "step":"choose_account_action_required","adoption_required":true,"redirect":"/usage",
            "email":b.email,"resolved_email":"linuxdo-A-1_x@linuxdo-connect.invalid","existing_account_email":b.email,
            "existing_account_bindable":true,"create_account_allowed":true,"choice_reason":"compat_email_match",
            "force_email_on_signup":force,"compat_email":b.email.to_ascii_uppercase(),
            "suggested_display_name":"Local"
        });
        let a = post(&b.app, &raw, EDITS).await;
        let d = post(&b.app, &raw, "{}").await;
        let ok = stored(&b, &token, Some(b.id), &b.email, &expected).await;
        clean(b, &jar).await;
        page(&a, &expected);
        page(&d, &expected);
        assert!(ok);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn ambiguous_normalized_email_never_picks_an_owner() {
    let mock = Mock::new().await;
    let (mut b, jar, q) = start_choice(&mock).await;
    let q = matched(&b, &q);
    let (other, _, _) = b.f.user("user").await;
    b.f.db
        .execute(
            "UPDATE public.users SET email=$1 WHERE id=$2",
            &[&format!("  {}  ", b.email.to_ascii_uppercase()), &other],
        )
        .await
        .unwrap();
    let r = callback(&b, &q, &jar, true).await;
    let none = no_pending(&b, &jar).await;
    clean(b, &jar).await;
    fragment(
        &r,
        "session_error&error_description=normalized+email+matched+multiple+users&error_message=USER_EMAIL_CONFLICT",
    );
    cleanup(&r, true);
    assert!(none);
}
fn denied(r: &Reply, status: u16, reason: &str) {
    assert_eq!(r.status.as_u16(), status);
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v["reason"] == reason && v.get("data").is_none());
    cleared(r);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn browser_mismatch_logout_and_callback_replay() {
    let mock = Mock::new().await;
    let (b, jar, q) = start_choice(&mock).await;
    b.set(FORCE, "true").await;
    let (b, token, raw) = handoff(b, &jar, &q).await;
    let wrong = post(
        &b.app,
        &format!(
            "{SESSION}={}; {BROWSER}={}",
            B64.encode(&token),
            B64.encode("other")
        ),
        EDITS,
    )
    .await;
    let foreign = post(&crate::application(config(&mock)).unwrap(), &raw, "{}").await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let logged_out = store.consume_pending_logout(&token, &jar[BROWSER]).await;
    let used = post(&b.app, &raw, "{}").await;
    let replay = callback(&b, &q, &jar, true).await;
    clean(b, &jar).await;
    denied(&wrong, 401, "PENDING_AUTH_BROWSER_MISMATCH");
    assert_eq!(foreign.status, StatusCode::NOT_IMPLEMENTED);
    assert!(logged_out.unwrap());
    denied(&used, 401, "PENDING_AUTH_SESSION_CONSUMED");
    fragment(&replay, LOGIN_FAILURE);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_choice_or_candidate_cannot_turn_into_login_or_binding() {
    for change in ["owner", "link", "intent", "expiry", "policy"] {
        let mock = Mock::new().await;
        let (b, jar, q) = start_choice(&mock).await;
        let q = matched(&b, &q);
        let (b, token, raw) = handoff(b, &jar, &q).await;
        match change {
            "owner" => {
                b.f.db
                    .execute(
                        "UPDATE public.users SET status='inactive' WHERE id=$1",
                        &[&b.id],
                    )
                    .await
                    .unwrap();
            }
            "link" => link(&b).await,
            "intent" => {
                b.f.db.execute("UPDATE public.pending_auth_sessions SET intent='bind_current_user',local_flow_state='{\"completion_response\":{\"redirect\":\"/usage\"}}' WHERE session_token=$1",&[&token]).await.unwrap();
            }
            "policy" => b.set(FORCE, "true").await,
            _ => {
                b.f.db.execute("UPDATE public.pending_auth_sessions SET expires_at=now()-interval '2 seconds' WHERE session_token=$1",&[&token]).await.unwrap();
            }
        }
        let r = post(&b.app, &raw, EDITS).await;
        let intact: bool = b.f.db.query_one(
            "SELECT consumed_at IS NULL AND NOT EXISTS(SELECT 1 FROM public.identity_adoption_decisions d
               WHERE d.pending_auth_session_id=s.id) FROM public.pending_auth_sessions s WHERE session_token=$1",
            &[&token],
        ).await.unwrap().get(0);
        clean(b, &jar).await;
        if change == "expiry" {
            denied(&r, 401, "PENDING_AUTH_SESSION_EXPIRED")
        } else {
            denied(&r, 404, "PENDING_AUTH_SESSION_NOT_FOUND")
        };
        assert!(intact);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_no_target_callbacks_cannot_duplicate_a_choice() {
    let mock = Mock::new().await;
    let (b, jar, q) = login_start(&mock, true).await;
    b.set(FORCE, "true").await;
    let q = q.replace("profile-root", "profile-avatar");
    let (first, second) = tokio::join!(callback(&b, &q, &jar, true), callback(&b, &q, &jar, true));
    let (winner, other) = if first
        .headers
        .get(LOCATION)
        .is_some_and(|v| v == "/auth/linuxdo/callback")
    {
        (first, second)
    } else {
        (second, first)
    };
    let count: i64 = b.f.db.query_one(
        "SELECT count(*) FROM public.pending_auth_sessions WHERE browser_session_key=$1 AND target_user_id IS NULL",
        &[&jar[BROWSER]],
    ).await.unwrap().get(0);
    let raw = format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(issued(&winner, true)),
        B64.encode(&jar[BROWSER])
    );
    let response = post(&b.app, &raw, EDITS).await;
    clean(b, &jar).await;
    assert_eq!(count, 1);
    fragment(&other, LOGIN_FAILURE);
    page(
        &response,
        &json!({"step":"create_account_required","adoption_required":true,"redirect":"/usage",
        "existing_account_email":"","existing_account_bindable":false,"create_account_allowed":true,
        "force_email_on_signup":true,"email_binding_required":true,"choice_reason":"force_email_on_signup",
        "suggested_display_name":"Local","suggested_avatar_url":"https://linux.do/user_avatar/linux.do/fixture/90/123.png"}),
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn no_direct_registration_and_no_fallback_from_a_filtered_identity() {
    let mock = Mock::new().await;
    let (b, jar, q) = start_choice(&mock).await;
    b.set(FORCE, "TRUE").await;
    b.set(VERIFY, " true ").await;
    let direct = callback(&b, &q, &jar, true).await;
    b.set(VERIFY, "true").await;
    link(&b).await;
    b.f.db
        .execute(
            "UPDATE public.users SET deleted_at=now() WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let deleted = callback(&b, &q, &jar, true).await;
    let none = no_pending(&b, &jar).await;
    clean(b, &jar).await;
    unsupported(&direct);
    unsupported(&deleted);
    assert!(none);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unsafe_suggestions_and_oversized_settings_do_not_reach_the_page() {
    let mock = Mock::new().await;
    let (b, jar, q) = start_choice(&mock).await;
    b.set(VERIFY, "true").await;
    let (b, _, raw) = handoff(b, &jar, &q.replace("profile-root", "profile-untrusted")).await;
    let denied_url = post(&b.app, &raw, "{}").await;
    b.set(FORCE, &"x".repeat(16385)).await;
    let oversized = post(&b.app, &raw, EDITS).await;
    clean(b, &jar).await;
    assert_eq!(denied_url.status, StatusCode::NOT_IMPLEMENTED);
    assert!(!String::from_utf8_lossy(&denied_url.body).contains("elsewhere.invalid"));
    denied(&oversized, 503, "SERVICE_UNAVAILABLE");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn conflict_appearing_after_issuance_invalidates_the_choice() {
    let mock = Mock::new().await;
    let (b, jar, q) = start_choice(&mock).await;
    let q = matched(&b, &q);
    let (mut b, _, raw) = handoff(b, &jar, &q).await;
    let (id, _, _) = b.f.user("user").await;
    b.f.db
        .execute(
            "UPDATE public.users SET email=$1 WHERE id=$2",
            &[&b.email.to_ascii_uppercase(), &id],
        )
        .await
        .unwrap();
    let invalid = post(&b.app, &raw, EDITS).await;
    clean(b, &jar).await;
    denied(&invalid, 404, "PENDING_AUTH_SESSION_NOT_FOUND");
}

#[path = "pending_verify.rs"]
mod pending_verify;
