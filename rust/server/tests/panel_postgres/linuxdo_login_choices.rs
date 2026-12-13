//! An existing owner may select suggestions while signing in, never a new binding.
use super::*;
const AVATAR: &str = "https://linux.do/user_avatar/linux.do/fixture/90/123.png";
const CDN: &str = "https://cdn.linux.do/user_avatar/fixture/90/456.png";
const NONE: &str = r#"{"adopt_display_name":false,"adopt_avatar":false}"#;
const NAME: &str = r#"{"adopt_display_name":true,"adopt_avatar":false}"#;
const IMAGE: &str = r#"{"adopt_display_name":false,"adopt_avatar":true}"#;
const BOTH: &str = r#"{"adopt_display_name":true,"adopt_avatar":true,"username":"ignored","suggested_avatar_url":"/ignored","role":"admin","target_user_id":1}"#;

async fn with_profile(mock: &Mock, mode: &str) -> (Binding, String) {
    let (b, jar, q) = configured_login(enabled(mock)).await;
    link(&b).await;
    b.set("auth_source_default_linuxdo_grant_on_first_bind", "true")
        .await;
    b.f.db.execute("INSERT INTO public.user_avatars(user_id,storage_provider,storage_key,url,content_type,byte_size,sha256)
        VALUES($1,'local','original','/local/original','image/png',123,'original-sha')",&[&b.id]).await.unwrap();
    let query = q.replace("profile-root", &format!("profile-{mode}"));
    let r = callback(&b, &query, &jar, true).await;
    let pair = format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(issued(&r, true)),
        B64.encode(&jar[BROWSER])
    );
    (b, pair)
}

// Check the authoritative decision and the materialized profile independently
// of the suggestions in the response. Declines must preserve local storage.
async fn saved(b: &Binding, name: Option<&str>, avatar: Option<&str>) -> bool {
    b.f.db.query_one("SELECT EXISTS(SELECT 1 FROM public.pending_auth_sessions s
        JOIN public.users u ON u.id=s.target_user_id
        JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
        JOIN public.auth_identities i ON i.id=d.identity_id AND i.user_id=u.id
        JOIN public.user_avatars a ON a.user_id=u.id
        WHERE u.id=$1 AND u.email=$2 AND u.role='user' AND u.balance=12.5 AND u.concurrency=4
          AND s.intent='login' AND s.consumed_at IS NOT NULL AND u.last_login_at IS NOT NULL
          AND s.local_flow_state->'completion_response'='{\"redirect\":\"/usage\"}'::jsonb
          AND i.provider_type='linuxdo' AND i.provider_subject='A-1_x' AND i.verified_at IS NULL
          AND i.metadata->>'keep'='true' AND i.metadata @> s.upstream_identity_claims
          AND d.adopt_display_name=($3::text IS NOT NULL) AND d.adopt_avatar=($4::text IS NOT NULL)
          AND u.username=coalesce($3,'panel-user-0') AND (i.metadata->>'display_name') IS NOT DISTINCT FROM $3
          AND (i.metadata->>'avatar_url') IS NOT DISTINCT FROM $4
          AND CASE WHEN $4 IS NULL THEN a.storage_provider='local' AND a.url='/local/original'
                   AND a.storage_key='original' AND a.content_type='image/png' AND a.byte_size=123 AND a.sha256='original-sha'
              ELSE a.storage_provider='remote_url' AND a.url=$4 AND a.storage_key='' AND a.content_type=''
                   AND a.byte_size=0 AND a.sha256='' END
          AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants WHERE user_id=u.id AND provider_type='linuxdo'))",
        &[&b.id,&b.email,&name,&avatar]).await.unwrap().get(0)
}
async fn intact(b: &Binding) -> bool {
    unchanged(b).await && b.f.db.query_one("SELECT EXISTS(SELECT 1 FROM public.users u JOIN public.user_avatars a ON a.user_id=u.id
      WHERE u.id=$1 AND u.username='panel-user-0' AND a.storage_key='original' AND a.url='/local/original' AND a.storage_provider='local'
        AND NOT EXISTS(SELECT 1 FROM public.identity_adoption_decisions d JOIN public.pending_auth_sessions s
           ON s.id=d.pending_auth_session_id WHERE s.target_user_id=u.id))",&[&b.id]).await.unwrap().get(0)
}
fn success(r: &Reply, name: &str, avatar: &str) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(LOCATION));
    cleared(r);
    let v = body(r);
    let d = &v["data"];
    assert!(
        v["code"] == 0
            && v["message"] == "success"
            && d["token_type"] == "Bearer"
            && d["expires_in"] == 86400
    );
    assert!(
        d["refresh_token"]
            .as_str()
            .is_some_and(|s| s.starts_with("rt_") && s.len() == 67)
    );
    assert!(
        d["access_token"]
            .as_str()
            .is_some_and(|s| s.split('.').count() == 3)
    );
    assert!(
        d["suggested_display_name"] == name
            && d["suggested_avatar_url"] == avatar
            && d["redirect"] == "/usage"
    );
    assert!(d.get("adoption_required").is_none() && d.as_object().unwrap().len() == 7);
}
async fn round_trip(input: &str, name: bool, avatar: bool) {
    let mock = Mock::new().await;
    let (b, raw) = with_profile(&mock, "avatar").await;
    let reply = post(&b.app, &raw, input).await;
    let stored = saved(&b, name.then_some("Local"), avatar.then_some(AVATAR)).await;
    let v = body(&reply);
    let token = v["data"]["access_token"].as_str().unwrap_or_default();
    let (code, me) =
        crate::router_json_request(b.app.clone(), "GET", "/api/v1/auth/me", token, json!({})).await;
    let second = post(&b.app, &raw, "{}").await;
    finish(b).await;
    success(&reply, "Local", AVATAR);
    assert!(stored);
    assert!(
        code == StatusCode::OK
            && me["data"]["username"] == if name { "Local" } else { "panel-user-0" }
    );
    if avatar {
        assert!(
            me["data"]["avatar_url"] == AVATAR
                && me["data"]["avatar_source"]["provider"] == "linuxdo"
        );
    }
    denied(&second, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert_eq!(mock.log.lock().unwrap().len(), 2);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn explicit_decline_is_a_login_not_a_binding() {
    round_trip(NONE, false, false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn name_only_preserves_local_avatar() {
    round_trip(NAME, true, false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn avatar_only_preserves_local_name() {
    round_trip(IMAGE, false, true).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn both_use_locked_suggestions_not_request_fields() {
    round_trip(BOTH, true, true).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_new_login_decision_defaults_each_absent_or_null_field_to_false() {
    round_trip(r#"{"adopt_display_name":true}"#, true, false).await;
    round_trip(
        r#"{"adopt_display_name":null,"adopt_avatar":true}"#,
        false,
        true,
    )
    .await;
    round_trip(r#"{"adopt_avatar":false}"#, false, false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unicode_name_is_capped_in_storage_not_the_suggestion() {
    let mock = Mock::new().await;
    let (b, raw) = with_profile(&mock, "unicode").await;
    let r = post(&b.app, &raw, NAME).await;
    let capped = format!("{}e\u{301}", "\u{661f}".repeat(98));
    let stored = saved(&b, Some(&capped), None).await;
    finish(b).await;
    success(&r, &format!("{capped}\u{1f680}tail"), AVATAR);
    assert!(stored);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unsafe_or_absent_requested_image_does_not_partially_apply_the_name() {
    for mode in ["root", "untrusted"] {
        let mock = Mock::new().await;
        let (b, raw) = with_profile(&mock, mode).await;
        let r = post(&b.app, &raw, BOTH).await;
        let clean = intact(&b).await;
        finish(b).await;
        denied(&r, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
        assert!(clean);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn locked_avatar_rolls_back_both_edits_and_the_decision() {
    let mock = Mock::new().await;
    let (b, raw) = with_profile(&mock, "cdn").await;
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.user_avatars WHERE user_id=$1 FOR UPDATE",
            &[&b.id],
        )
        .await
        .unwrap();
    let blocked = timeout(Duration::from_secs(3), post(&b.app, &raw, BOTH)).await;
    b.f.db.batch_execute("ROLLBACK").await.unwrap();
    let clean = intact(&b).await;
    let retry = post(&b.app, &raw, BOTH).await;
    let stored = saved(&b, Some("Local"), Some(CDN)).await;
    finish(b).await;
    denied(
        &blocked.expect("bounded lock wait"),
        503,
        "SERVICE_UNAVAILABLE",
    );
    assert!(clean);
    success(&retry, "Local", CDN);
    assert!(stored);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn competing_decisions_never_merge_or_issue_twice() {
    let mock = Mock::new().await;
    let (b, raw) = with_profile(&mock, "avatar").await;
    let (r1, r2) = tokio::join!(post(&b.app, &raw, NAME), post(&b.app, &raw, IMAGE));
    let (winner, other, name, avatar) = if r1.status == StatusCode::OK {
        (r1, r2, Some("Local"), None)
    } else {
        (r2, r1, None, Some(AVATAR))
    };
    let stored = saved(&b, name, avatar).await;
    finish(b).await;
    success(&winner, "Local", AVATAR);
    denied(&other, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert!(stored);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn invalid_unselected_suggestions_are_not_a_capacity_failure() {
    // An unselected suggestion still enters identity metadata on success and
    // can appear later in /auth/me. Do not echo or save unsafe claims.
    for (mode, decision) in [("untrusted", NAME), ("control", NONE)] {
        let mock = Mock::new().await;
        let (b, raw) = with_profile(&mock, mode).await;
        let reply = post(&b.app, &raw, decision).await;
        let clean = intact(&b).await;
        finish(b).await;
        denied(&reply, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
        assert!(clean && !String::from_utf8_lossy(&reply.body).contains("elsewhere.invalid"));
    }
}
