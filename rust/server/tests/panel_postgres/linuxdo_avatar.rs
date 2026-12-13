//! No image download. Only the original loopback callback supplies the URL.
use super::*;

const URL: &str = "https://linux.do/user_avatar/linux.do/fixture/90/123.png";
const CDN: &str = "https://cdn.linux.do/user_avatar/fixture/90/456.png";
const ONLY: &str = r#"{"adopt_display_name":false,"adopt_avatar":true}"#;
const BOTH: &str = r#"{"adopt_display_name":true,"adopt_avatar":true}"#;
const UNSUPPORTED: &str = "PENDING_AUTH_COMPLETION_UNSUPPORTED";

async fn with_suggestion(mock: &Mock, mode: &str) -> (Binding, String) {
    let (b, jar, query) = start(mock).await;
    let query = query.replace("profile-root", &format!("profile-{mode}"));
    let raw = issue(&b, &jar, &query).await;
    (b, raw)
}

async fn install_local_avatar(b: &Binding) -> i64 {
    b.f.db.query_one(
        "INSERT INTO public.user_avatars(user_id,storage_provider,storage_key,url,content_type,byte_size,sha256)
         VALUES($1,'local','old-key','/local/avatar','image/png',123,'old-sha') RETURNING id",
        &[&b.id],
    ).await.unwrap().get(0)
}

async fn unchanged(b: &Binding, id: i64) -> bool {
    b.f.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.users u JOIN public.user_avatars a ON a.user_id=u.id
            WHERE u.id=$1 AND u.username='panel-user-0' AND u.balance=12.5 AND u.concurrency=4
              AND a.id=$2 AND a.url='/local/avatar'
              AND a.storage_provider='local' AND a.storage_key='old-key' AND a.byte_size=123
              AND a.content_type='image/png' AND a.sha256='old-sha'
              AND NOT EXISTS(SELECT 1 FROM public.auth_identities WHERE user_id=u.id AND provider_type='linuxdo')
              AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants WHERE user_id=u.id)
              AND NOT EXISTS(SELECT 1 FROM public.pending_auth_sessions s LEFT JOIN public.identity_adoption_decisions d
                  ON d.pending_auth_session_id=s.id WHERE s.target_user_id=u.id AND (s.consumed_at IS NOT NULL OR d.id IS NOT NULL)))",
        &[&b.id, &id],
    ).await.unwrap().get(0)
}

async fn saved(b: &Binding, url: &str, name: bool, existing: Option<i64>) -> bool {
    b.f.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.users u JOIN public.user_avatars a ON a.user_id=u.id
            JOIN public.pending_auth_sessions s ON s.target_user_id=u.id
            JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
            JOIN public.auth_identities i ON i.id=d.identity_id AND i.user_id=u.id
          WHERE u.id=$1 AND u.email=$2 AND s.consumed_at IS NOT NULL AND d.adopt_display_name=$3
            AND d.adopt_avatar AND i.provider_type='linuxdo' AND i.provider_subject=s.provider_subject
            AND a.storage_provider='remote_url' AND a.url=$4 AND a.storage_key='' AND a.content_type=''
            AND a.byte_size=0 AND a.sha256='' AND ($5::bigint IS NULL OR a.id=$5)
            AND i.metadata->>'avatar_url'=$4 AND i.metadata->>'suggested_avatar_url'=$4
            AND i.metadata @> s.upstream_identity_claims
            AND CASE WHEN $3 THEN u.username='Local' AND i.metadata->>'display_name'='Local'
                     ELSE u.username='panel-user-0' AND NOT (i.metadata ? 'display_name') END)",
        &[&b.id, &b.email, &name, &url, &existing],
    ).await.unwrap().get(0)
}

fn completed(reply: &Reply, url: &str) {
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert!(!reply.headers.contains_key(LOCATION));
    cleared(reply);
    let v: Value = serde_json::from_slice(&reply.body).unwrap();
    assert!(
        v == json!({"code":0,"message":"success","data":{
            "redirect":"/profile", "adoption_required":true, "suggested_display_name":"Local",
            "suggested_avatar_url":url
        }})
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn avatar_only_uses_the_stored_url_and_preserves_the_username() {
    let mock = Mock::new().await;
    let (b, raw) = with_suggestion(&mock, "avatar").await;
    let prompt = post(&b.app, &raw, "{}").await;
    let before = effects(&b, false).await;
    let reply=post(&b.app,&raw,r#"{"adopt_display_name":false,"adopt_avatar":true,
        "avatar_url":"https://elsewhere.invalid/ignored","suggested_avatar_url":"/local/forged","target_user_id":1}"#).await;
    let stored = saved(&b, URL, false, None).await;
    let replay = post(&b.app, &raw, BOTH).await;
    let (status, profile) = crate::get("/api/v1/auth/me", &b.token).await;
    finish(b).await;
    assert_eq!(prompt.status, StatusCode::OK);
    assert!(!prompt.headers.contains_key(SET_COOKIE));
    assert_eq!(before, expected(0, 0));
    completed(&reply, URL);
    assert!(stored);
    reason(&replay, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert_eq!(status, StatusCode::OK);
    assert!(profile["data"]["username"] == "panel-user-0" && profile["data"]["avatar_url"] == URL);
    assert!(profile["data"]["avatar_source"] == json!({"provider":"linuxdo","source":"linuxdo"}));
    assert!(profile["data"]["profile_sources"]["avatar"] == profile["data"]["avatar_source"]);
    assert_eq!(mock.log.lock().unwrap().len(), 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn both_choices_replace_old_storage_fields_and_keep_unrelated_identity_metadata() {
    let mock = Mock::new().await;
    let (b, raw) = with_suggestion(&mock, "cdn").await;
    let old = install_local_avatar(&b).await;
    b.f.db.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
         VALUES($1,'linuxdo','linuxdo','A-1_x','{\"keep\":true,\"display_name\":\"old\",\"avatar_url\":\"/local/avatar\"}')",
        &[&b.id],
    ).await.unwrap();
    let reply = post(&b.app, &raw, BOTH).await;
    let stored = saved(&b, CDN, true, Some(old)).await;
    let kept: bool = b.f.db.query_one(
        "SELECT metadata->>'keep'='true' FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo'", &[&b.id],
    ).await.unwrap().get(0);
    let (status, profile) = crate::get("/api/v1/user/profile", &b.token).await;
    finish(b).await;
    completed(&reply, CDN);
    assert!(stored && kept);
    assert_eq!(status, StatusCode::OK);
    let data = &profile["data"];
    assert!(data["username"] == "Local" && data["avatar_url"] == CDN);
    assert!(
        data["avatar_source"]["provider"] == "linuxdo"
            && data["username_source"]["provider"] == "linuxdo"
    );
    assert!(!profile.to_string().contains("old-key"));
    assert_eq!(mock.log.lock().unwrap().len(), 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_untrusted_or_incomplete_avatar_choice_does_not_clear_an_existing_picture() {
    for mode in ["root", "untrusted", "avatar"] {
        let mock = Mock::new().await;
        let (b, raw) = with_suggestion(&mock, mode).await;
        let id = install_local_avatar(&b).await;
        let body = if mode == "avatar" {
            r#"{"adopt_avatar":true}"#
        } else {
            BOTH
        };
        let failed = post(&b.app, &raw, body).await;
        let same = unchanged(&b, id).await;
        finish(b).await;
        reason(&failed, 501, UNSUPPORTED);
        assert!(same);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn previous_router_changed_claims_and_changed_target_fail_closed() {
    for change in ["UPDATE public.users SET password_hash='changed' WHERE id=$1",
        "UPDATE public.pending_auth_sessions SET upstream_identity_claims=jsonb_set(upstream_identity_claims,
         '{suggested_avatar_url}','\"https://linux.do/user_avatar/other.png\"') WHERE target_user_id=$1"] {
        let mock=Mock::new().await;
        let (b,raw)=with_suggestion(&mock,"avatar").await;
        let id=install_local_avatar(&b).await;
        let other=crate::application(config(&mock)).unwrap();
        let fresh=post(&other,&raw,ONLY).await;
        b.f.db.execute(change,&[&b.id]).await.unwrap();
        let stale=post(&b.app,&raw,ONLY).await;
        let same=unchanged(&b,id).await;finish(b).await;
        for r in [fresh,stale]{reason(&r,501,UNSUPPORTED);}assert!(same);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn late_grant_error_and_locked_avatar_roll_back_then_retry_both_changes() {
    let mock = Mock::new().await;
    let (b, raw) = with_suggestion(&mock, "avatar").await;
    let id = install_local_avatar(&b).await;
    b.set(GRANT, "true").await;
    b.f.db.batch_execute("BEGIN").await.unwrap();
    b.f.db
        .query_one(
            "SELECT id FROM public.user_avatars WHERE id=$1 FOR UPDATE",
            &[&id],
        )
        .await
        .unwrap();
    let locked = timeout(Duration::from_secs(3), post(&b.app, &raw, BOTH)).await;
    b.f.db.batch_execute("ROLLBACK").await.unwrap();
    let untouched = unchanged(&b, id).await;
    b.set(
        TERMS,
        r#"[{"group_id":9223372036854775807,"validity_days":7}]"#,
    )
    .await;
    let failed = post(&b.app, &raw, BOTH).await;
    let reverted = unchanged(&b, id).await;
    b.set(TERMS, "[]").await;
    let retry = post(&b.app, &raw, BOTH).await;
    let stored = saved(&b, URL, true, Some(id)).await;
    let actual = effects(&b, true).await;
    finish(b).await;
    for r in [locked.expect("bounded lock"), failed] {
        reason(&r, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    }
    assert!(untouched && reverted);
    completed(&retry, URL);
    assert!(
        stored
            && actual.expected_amounts
            && actual.grants == 1
            && actual.consumed == 1
            && actual.decisions == 1
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn competing_avatar_only_and_combined_choices_commit_just_one() {
    let mock = Mock::new().await;
    let (b, raw) = with_suggestion(&mock, "avatar").await;
    b.set(GRANT, "true").await;
    let (both, only) = tokio::join!(post(&b.app, &raw, BOTH), post(&b.app, &raw, ONLY));
    let name = both.status == StatusCode::OK;
    let stored = saved(&b, URL, name, None).await;
    let actual = effects(&b, true).await;
    finish(b).await;
    let (winner, loser) = if name { (both, only) } else { (only, both) };
    completed(&winner, URL);
    reason(&loser, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert!(
        stored
            && actual.identities == 1
            && actual.decisions == 1
            && actual.consumed == 1
            && actual.grants == 1
            && actual.expected_amounts
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn metadata_limit_includes_the_new_avatar_reference_and_allows_retry_without_it() {
    let mock = Mock::new().await;
    let (b, raw) = with_suggestion(&mock, "avatar").await;
    let old = install_local_avatar(&b).await;
    b.f.db.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
         SELECT target_user_id,provider_type,provider_key,provider_subject,
                jsonb_build_object('keep',repeat('x',65536-octet_length((upstream_identity_claims || '{\"keep\":\"\"}'::jsonb)::text)))
           FROM public.pending_auth_sessions WHERE target_user_id=$1",
        &[&b.id],
    ).await.unwrap();
    let failure = post(&b.app, &raw, ONLY).await;
    let before = effects(&b, false).await;
    let retry = confirm(&b, &raw).await;
    let intact: bool =
        b.f.db
            .query_one(
                "SELECT octet_length(i.metadata::text)=65536 AND NOT (i.metadata ? 'avatar_url')
           AND a.url='/local/avatar' AND a.storage_key='old-key' AND a.id=$2
         FROM public.auth_identities i JOIN public.user_avatars a ON i.user_id=a.user_id
         WHERE i.user_id=$1 AND i.provider_type='linuxdo'",
                &[&b.id, &old],
            )
            .await
            .unwrap()
            .get(0);
    finish(b).await;
    reason(&failure, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    assert_eq!(
        (before.decisions, before.consumed, before.grants),
        (0, 0, 0)
    );
    completed(&retry, URL);
    assert!(intact);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_foreign_owner_stops_both_edits_before_avatar_replacement() {
    let mock = Mock::new().await;
    let (mut b, raw) = with_suggestion(&mock, "avatar").await;
    let id = install_local_avatar(&b).await;
    let (other, _, _) = b.f.user("user").await;
    b.f.db.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
         VALUES($1,'linuxdo','linuxdo','A-1_x')", &[&other],
    ).await.unwrap();
    let reply = post(&b.app, &raw, BOTH).await;
    let same = unchanged(&b, id).await;
    let owned: bool =
        b.f.db
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM public.auth_identities WHERE user_id=$1
          AND provider_type='linuxdo' AND metadata='{}')
         AND NOT EXISTS(SELECT 1 FROM public.user_avatars WHERE user_id=$1)",
                &[&other],
            )
            .await
            .unwrap()
            .get(0);
    finish(b).await;
    reason(&reply, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    assert!(same && owned);
}
