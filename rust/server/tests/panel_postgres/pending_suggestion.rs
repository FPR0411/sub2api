//! LinuxDo current-user binding: return a suggestion, not a completed bind.
use super::*;

const AVATAR: &str = "https://linux.do/user_avatar/linux.do/fixture/90/123.png";
async fn pending(b: &Binding) -> Pending {
    let p = Pending::new(b, "suggestion", "browser").await;
    let claims = json!({
        "subject":"123", "email":"linuxdo-123@linuxdo-connect.invalid", "username":"private",
        "suggested_display_name":"  Local  ", "suggested_avatar_url":format!(" {AVATAR} "),
        "compat_email":"hidden@example.invalid", "extra":{"secret":"private"}
    });
    let flow = json!({"promo_code":"private", "completion_response":{
        "redirect":"/profile?tab=identity", "access_token":"private", "refresh_token":"private",
        "token_type":"private", "expires_in":3600
    }});
    b.f.db.execute(
        "UPDATE public.pending_auth_sessions SET intent='bind_current_user',provider_key='linuxdo',
         provider_type='linuxdo',provider_subject='123',redirect_to='/dashboard',
         resolved_email='linuxdo-123@linuxdo-connect.invalid',completion_code_hash='',
         completion_code_expires_at=NULL,upstream_identity_claims=$2::text::jsonb,
         local_flow_state=$3::text::jsonb WHERE id=$1",
        &[&p.id,&claims.to_string(),&flow.to_string()],
    ).await.unwrap();
    p
}
fn prompt(r: &Reply, expected: Value) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(SET_COOKIE) && !r.headers.contains_key("location"));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(
        v == json!({"code":0,"message":"success","data":expected}),
        "unexpected public projection"
    );
}
fn both() -> Value {
    json!({"adoption_required":true,"suggested_display_name":"Local","suggested_avatar_url":AVATAR,"redirect":"/profile?tab=identity"})
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn first_exchange_only_returns_a_bounded_prompt_and_null_is_not_a_decision() {
    let b = Binding::new().await;
    let p = pending(&b).await;
    let raw = pair(&p.token, "browser");
    let old = p.version(&b).await;
    let mut replies = Vec::new();
    for input in [
        "{}",
        "",
        r#"{"adopt_avatar":null,"adopt_display_name":null}"#,
        r#"{"adopt_avatar":true,"ADOPT_AVATAR":null}"#,
        r#"{"target_user_id":1,"redirect":"//elsewhere.invalid"}"#,
    ] {
        replies.push(exchange(&b, &[&raw], input).await);
    }
    let mut decided = Vec::new();
    for input in [
        r#"{"adopt_avatar":false}"#,
        r#"{"adopt_display_name":true}"#,
        r#"{"ADOPT_AVATAR":true}"#,
    ] {
        decided.push(exchange(&b, &[&raw], input).await);
    }
    let new = p.version(&b).await;
    p.remove(&b).await;
    b.finish().await;
    assert_eq!(old, new);
    for r in replies {
        prompt(&r, both());
    }
    for r in decided {
        problem(&r, UNSUPPORTED, false, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn fallback_redirect_and_each_individual_suggestion_match_the_vue_shape() {
    let b = Binding::new().await;
    let p = pending(&b).await;
    let raw = pair(&p.token, "browser");
    b.f.db.execute("UPDATE public.pending_auth_sessions SET
        local_flow_state='{\"completion_response\":{}}', upstream_identity_claims=upstream_identity_claims-'suggested_display_name' WHERE id=$1",&[&p.id]).await.unwrap();
    let avatar = exchange(&b, &[&raw], "{}").await;
    b.f.db.execute("UPDATE public.pending_auth_sessions SET upstream_identity_claims=
        upstream_identity_claims || jsonb_build_object('suggested_display_name',$2::text,'suggested_avatar_url','  ') WHERE id=$1",&[&p.id,&" \u{3000}Local \u{3000}"]).await.unwrap();
    let name = exchange(&b, &[&raw], "{}").await;
    p.remove(&b).await;
    b.finish().await;
    prompt(
        &avatar,
        json!({"adoption_required":true,"suggested_avatar_url":AVATAR,"redirect":"/dashboard"}),
    );
    prompt(
        &name,
        json!({"adoption_required":true,"suggested_display_name":"Local","redirect":"/dashboard"}),
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn other_flows_legacy_unbound_and_inactive_targets_never_disclose_a_suggestion() {
    let b = Binding::new().await;
    let mut denied = Vec::new();
    for change in [
        "intent='login'",
        "browser_session_key=''",
        "provider_key='other'",
        "provider_type='oidc'",
        "provider_subject='321'",
        "resolved_email='other@example.invalid'",
        "target_user_id=NULL",
        "local_flow_state=jsonb_set(local_flow_state,'{completion_response,step}','\"choice\"')",
        "local_flow_state=jsonb_set(local_flow_state,'{completion_response,error}','\"invitation_required\"')",
        "local_flow_state=jsonb_set(local_flow_state,'{completion_response,requires_email_completion}','true')",
        "upstream_identity_claims=upstream_identity_claims-'suggested_display_name'-'suggested_avatar_url'",
    ] {
        let p = pending(&b).await;
        b.f.db
            .execute(
                &format!("UPDATE public.pending_auth_sessions SET {change} WHERE id=$1"),
                &[&p.id],
            )
            .await
            .unwrap();
        denied.push(exchange(&b, &[&pair(&p.token, "browser")], "{}").await);
        p.remove(&b).await;
    }
    let p = pending(&b).await;
    let raw = pair(&p.token, "browser");
    let control = exchange(&b, &[&raw], "{}").await;
    for change in ["status='disabled'", "status='active',deleted_at=now()"] {
        b.f.db
            .execute(
                &format!("UPDATE public.users SET {change} WHERE id=$1"),
                &[&b.id],
            )
            .await
            .unwrap();
        denied.push(exchange(&b, &[&raw], "{}").await);
    }
    p.remove(&b).await;
    b.finish().await;
    prompt(&control, both());
    for r in denied {
        problem(&r, UNSUPPORTED, false, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unsafe_suggestions_or_redirects_and_oversize_values_are_not_reflected() {
    let b = Binding::new().await;
    let p = pending(&b).await;
    let raw = pair(&p.token, "browser");
    let mut denied = Vec::new();
    let control = exchange(&b, &[&raw], "{}").await;
    for (key, value) in [
        (
            "suggested_avatar_url",
            json!("http://127.0.0.1/user_avatar/x"),
        ),
        (
            "suggested_avatar_url",
            json!("https://linux.do@other.invalid/user_avatar/a"),
        ),
        (
            "suggested_avatar_url",
            json!("https://linux.do/user_avatar/../x"),
        ),
        ("suggested_avatar_url", json!("data:text/html,PRIVATE")),
        (
            "suggested_avatar_url",
            json!("https://linux.do/user_avatar/x?key=private"),
        ),
        ("suggested_display_name", json!({"email":"hidden"})),
        ("suggested_display_name", json!("a\nb")),
        ("suggested_display_name", json!("x".repeat(513))),
        ("suggested_display_name", json!("x".repeat(100_000))),
    ] {
        let input =
            json!({"subject":"123","email":"linuxdo-123@linuxdo-connect.invalid",(key):value});
        b.f.db.execute("UPDATE public.pending_auth_sessions SET upstream_identity_claims=$2::text::jsonb WHERE id=$1",&[&p.id,&input.to_string()]).await.unwrap();
        denied.push(exchange(&b, &[&raw], "{}").await);
    }
    for redirect in [
        "//elsewhere.invalid",
        "/\\elsewhere.invalid",
        "/https://elsewhere.invalid",
        "/profile\r\nnext",
        "/%2felsewhere.invalid",
        &format!("/{}", "x".repeat(2048)),
    ] {
        b.f.db.execute("UPDATE public.pending_auth_sessions SET
            upstream_identity_claims=jsonb_build_object('subject','123','email',resolved_email,'suggested_display_name','Local'),
            local_flow_state=jsonb_set(local_flow_state,'{completion_response,redirect}',to_jsonb($2::text)) WHERE id=$1",&[&p.id,&redirect]).await.unwrap();
        denied.push(exchange(&b, &[&raw], "{}").await);
    }
    p.remove(&b).await;
    b.finish().await;
    prompt(&control, both());
    for r in denied {
        problem(&r, UNSUPPORTED, false, false);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn mixed_registration_and_verification_states_are_not_profile_prompts() {
    let b = Binding::new().await;
    let mut replies = Vec::new();
    for change in [
        "registration_password_hash='fixture'",
        "completion_code_hash='fixture'",
        "completion_code_expires_at=now()+interval '30 seconds'",
        "email_verified_at=now()",
        "totp_verified_at=now()",
        "password_verified_at=now()",
        "upstream_identity_claims=jsonb_set(upstream_identity_claims,'{subject}','123')",
        "upstream_identity_claims=upstream_identity_claims-'email'",
    ] {
        let p = pending(&b).await;
        b.f.db
            .execute(
                &format!("UPDATE public.pending_auth_sessions SET {change} WHERE id=$1"),
                &[&p.id],
            )
            .await
            .unwrap();
        replies.push(exchange(&b, &[&pair(&p.token, "browser")], "{}").await);
        p.remove(&b).await;
    }
    b.finish().await;
    for r in replies {
        problem(&r, UNSUPPORTED, false, false);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn suggestion_is_never_cached_across_browser_mismatch_expiry_or_logout() {
    let b = Binding::new().await;
    let p = pending(&b).await;
    let raw = pair(&p.token, "browser");
    let good = exchange(&b, &[&raw], "{}").await;
    let wrong = exchange(&b, &[&pair(&p.token, "other")], "{}").await;
    b.f.db.execute("UPDATE public.pending_auth_sessions SET expires_at=now()-interval '5 minutes' WHERE id=$1",&[&p.id]).await.unwrap();
    let expired = exchange(&b, &[&raw], "{}").await;
    b.f.db.execute("UPDATE public.pending_auth_sessions SET expires_at=now()+interval '5 minutes' WHERE id=$1",&[&p.id]).await.unwrap();
    let logout = call(&b, LOGOUT, "", &[], &[&raw], String::new()).await;
    let used = exchange(&b, &[&raw], "{}").await;
    p.remove(&b).await;
    b.finish().await;
    prompt(&good, both());
    problem(&wrong, MISMATCH, true, false);
    problem(&expired, EXPIRED, true, false);
    assert_eq!(logout.status, StatusCode::OK);
    problem(&used, CONSUMED, true, false);
}
