//! Exercise actual synthetic start and callback; no hand-crafted pending claims.
use super::*;

const NAME: &str = r#"{"adopt_display_name":true,"adopt_avatar":false}"#;
const AVATAR: &str = "https://linux.do/user_avatar/linux.do/fixture/90/123.png";
async fn adopt(b: &Binding, raw: &str) -> Reply {
    post(&b.app, raw, NAME).await
}

// Read the saved decision together with its own identity and the original
// suggestion. A profile update or a detached decision alone is not success.
async fn matches_choice(b: &Binding, expected: &str, accept: bool) -> bool {
    b.f.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.users u
           JOIN public.pending_auth_sessions s ON s.target_user_id=u.id
           JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
           JOIN public.auth_identities i ON i.id=d.identity_id AND i.user_id=u.id
          WHERE u.id=$1 AND u.email=$2 AND u.username=$3 AND s.consumed_at IS NOT NULL
            AND d.adopt_display_name=$4 AND NOT d.adopt_avatar
            AND i.provider_type='linuxdo' AND i.provider_key='linuxdo'
            AND i.provider_subject=s.provider_subject AND i.metadata @> s.upstream_identity_claims
            AND CASE WHEN $4 THEN i.metadata->>'display_name'=$3 ELSE NOT (i.metadata ? 'display_name') END)",
        &[&b.id, &b.email, &expected, &accept],
    ).await.unwrap().get(0)
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_the_issuing_router_can_adopt_and_only_from_stored_claims() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    let plain = crate::application(crate::panel_config()).unwrap();
    let fresh = crate::application(config(&mock)).unwrap();
    let ignored = [
        post(&plain, &raw, NAME).await,
        post(&fresh, &raw, NAME).await,
    ];
    let untouched = effects(&b, false).await;
    let reply = post(
        &b.app,
        &raw,
        r#"{"adopt_display_name":true,"adopt_avatar":false,"display_name":"forged",
            "suggested_display_name":"forged","username":"forged","target_user_id":1}"#,
    )
    .await;
    let replay = confirm(&b, &raw).await;
    let matched = matches_choice(&b, "linuxdo_A-1_x", true).await;
    finish(b).await;
    for r in ignored {
        reason(&r, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
    }
    assert_eq!(untouched, expected(0, 0));
    success(&reply);
    assert!(matched);
    reason(&replay, 401, "PENDING_AUTH_SESSION_CONSUMED");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn truncate_after_one_hundred_unicode_scalars_keep_original_claims_and_avatar() {
    let mock = Mock::new().await;
    let (b, jar, query) = start(&mock).await;
    b.f.db.execute(
        "INSERT INTO public.user_avatars(user_id,storage_provider,storage_key,url,content_type,byte_size,sha256)
         VALUES($1,'local','fixture','/local/avatar','image/png',5,'fixture')",
        &[&b.id],
    ).await.unwrap();
    b.f.db.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
         VALUES($1,'linuxdo','linuxdo','A-1_x','{\"display_name\":\"old\",\"avatar_url\":\"/local/avatar\",\"kept\":true}')",
        &[&b.id],
    ).await.unwrap();
    let avatar_version = async || -> String {
        b.f.db
            .query_one(
                "SELECT xmin::text FROM public.user_avatars WHERE user_id=$1",
                &[&b.id],
            )
            .await
            .unwrap()
            .get(0)
    };
    let before = avatar_version().await;
    let raw = issue(&b, &jar, &query.replace("profile-root", "profile-unicode")).await;
    let reply = adopt(&b, &raw).await;
    let expected_name = format!("{}e\u{301}", "\u{661f}".repeat(98));
    let suggestion = format!("{expected_name}\u{1f680}tail");
    let matched = matches_choice(&b, &expected_name, true).await;
    let retained: bool = b.f.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo'
           AND metadata->>'avatar_url'='/local/avatar' AND metadata->>'kept'='true'
           AND metadata->>'suggested_display_name'=$2 AND metadata->>'username'='provider_handle')",
        &[&b.id, &suggestion],
    ).await.unwrap().get(0);
    let after = avatar_version().await;
    let (status, profile) = crate::get("/api/v1/auth/me", &b.token).await;
    finish(b).await;
    assert_eq!(reply.status, StatusCode::OK);
    cleared(&reply);
    let v: Value = serde_json::from_slice(&reply.body).unwrap();
    assert!(
        v == json!({"code":0,"message":"success","data":{"redirect":"/profile","adoption_required":true,
        "suggested_display_name":suggestion,"suggested_avatar_url":AVATAR}})
    );
    assert!(matched, "stored decision and both names must agree");
    assert!(
        retained,
        "preserve source suggestions and unrelated identity fields"
    );
    assert_eq!(before, after, "avatar row was rewritten");
    assert_eq!(status, StatusCode::OK);
    let data = &profile["data"];
    assert!(data["username"] == expected_name && data["avatar_url"] == "/local/avatar");
    let identity = &data["identities"]["linuxdo"];
    assert!(identity["bound"] == true && identity["display_name"] == expected_name);
    assert!(!profile.to_string().contains("provider_handle"));
    assert_eq!(mock.log.lock().unwrap().len(), 2, "no avatar request");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn late_grant_failure_undoes_the_name_and_permits_a_retry() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    b.set(GRANT, "true").await;
    b.set(
        TERMS,
        r#"[{"group_id":9223372036854775807,"validity_days":7}]"#,
    )
    .await;
    let failed = adopt(&b, &raw).await;
    let reverted = effects(&b, false).await;
    b.set(TERMS, "[]").await;
    let retry = adopt(&b, &raw).await;
    let matched = matches_choice(&b, "linuxdo_A-1_x", true).await;
    let saved = effects(&b, true).await;
    finish(b).await;
    reason(&failed, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    assert_eq!(reverted, expected(0, 0));
    success(&retry);
    assert!(matched && saved.expected_amounts && saved.grants == 1 && saved.consumed == 1);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_foreign_identity_never_changes_either_profile() {
    let mock = Mock::new().await;
    let (mut b, raw) = prepared(&mock).await;
    let (other, _, _) = b.f.user("user").await;
    b.f.db.execute(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
         VALUES($1,'linuxdo','linuxdo','A-1_x')",
        &[&other],
    ).await.unwrap();
    let reply = adopt(&b, &raw).await;
    let saved = effects(&b, false).await;
    let intact: bool = b.f.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.users u JOIN public.auth_identities i ON i.user_id=u.id
          WHERE u.id=$1 AND u.username='panel-user-1' AND i.metadata='{}')",
        &[&other],
    ).await.unwrap().get(0);
    finish(b).await;
    reason(&reply, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    assert_eq!(saved, expected(0, 0));
    assert!(intact);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn competing_choices_store_the_winners_name_and_exactly_one_grant() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    b.set(GRANT, "true").await;
    let (yes, no) = tokio::join!(adopt(&b, &raw), confirm(&b, &raw));
    let accepted = yes.status == StatusCode::OK;
    let matched = matches_choice(
        &b,
        if accepted {
            "linuxdo_A-1_x"
        } else {
            "panel-user-0"
        },
        accepted,
    )
    .await;
    let saved = effects(&b, true).await;
    finish(b).await;
    let (winner, other) = if accepted { (yes, no) } else { (no, yes) };
    success(&winner);
    reason(&other, 401, "PENDING_AUTH_SESSION_CONSUMED");
    assert!(
        matched
            && saved.identities == 1
            && saved.decisions == 1
            && saved.consumed == 1
            && saved.grants == 1
            && saved.expected_amounts
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unsafe_name_and_stale_callback_are_never_writable() {
    let mock = Mock::new().await;
    let (b, jar, q) = start(&mock).await;
    let raw = issue(&b, &jar, &q.replace("profile-root", "profile-control")).await;
    let unsafe_name = adopt(&b, &raw).await;
    let untouched = effects(&b, false).await;
    finish(b).await;
    let (b, raw) = prepared(&mock).await;
    b.f.db
        .execute(
            "UPDATE public.users SET password_hash='changed' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let stale = adopt(&b, &raw).await;
    let after = effects(&b, false).await;
    finish(b).await;
    for r in [unsafe_name, stale] {
        reason(&r, 501, "PENDING_AUTH_COMPLETION_UNSUPPORTED");
    }
    assert_eq!(untouched, expected(0, 0));
    assert_eq!(after, expected(0, 0));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn name_overflow_in_merged_metadata_does_not_consume_or_change_existing_rows() {
    let mock = Mock::new().await;
    let (b, raw) = prepared(&mock).await;
    // The identity fits with the immutable provider claims alone. Only the
    // adopted display_name would put the merged JSON above 64 KiB.
    let id: i64 = b.f.db.query_one(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
         SELECT target_user_id,provider_type,provider_key,provider_subject,
                jsonb_build_object('keep',repeat('x',65536-octet_length((upstream_identity_claims || '{\"keep\":\"\"}'::jsonb)::text)))
           FROM public.pending_auth_sessions WHERE target_user_id=$1 RETURNING id",
        &[&b.id],
    ).await.unwrap().get(0);
    let failed = adopt(&b, &raw).await;
    let unchanged: bool = b.f.db.query_one(
        "SELECT username='panel-user-0' AND NOT (i.metadata ? 'display_name') AND NOT (i.metadata ? 'subject')
                AND NOT EXISTS (SELECT 1 FROM public.pending_auth_sessions WHERE target_user_id=u.id AND consumed_at IS NOT NULL)
         FROM public.users u JOIN public.auth_identities i ON u.id=i.user_id WHERE i.id=$1",
        &[&id],
    ).await.unwrap().get(0);
    let retry = confirm(&b, &raw).await;
    let size: i32 =
        b.f.db
            .query_one(
                "SELECT octet_length(metadata::text) FROM public.auth_identities WHERE id=$1",
                &[&id],
            )
            .await
            .unwrap()
            .get(0);
    finish(b).await;
    reason(&failed, 500, "PENDING_AUTH_ADOPTION_APPLY_FAILED");
    assert!(unchanged);
    success(&retry);
    assert_eq!(size, 65536);
}
