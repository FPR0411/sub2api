//! Third-party sign-in removal, over HTTP against the disposable Go schema.
use super::{Binding, StatusCode, Value, json, router_json_request};

const ROOT: &str = "/api/v1/user/account-bindings";
const AUDIT_PATH: &str = "/api/v1/user/account-bindings/:provider";

impl Binding {
    async fn remove(&self, provider: &str) -> (StatusCode, Value) {
        router_json_request(
            self.app.clone(),
            "DELETE",
            &format!("{ROOT}/{provider}"),
            &self.token,
            json!({"user_id":-1,"provider":"email"}),
        )
        .await
    }
    pub(super) async fn refresh_after(&self, login: &Value) -> (StatusCode, Value) {
        router_json_request(
            self.app.clone(),
            "POST",
            "/api/v1/auth/refresh",
            "",
            json!({"refresh_token": login["data"]["refresh_token"]}),
        )
        .await
    }
    async fn add_method(&self, id: i64, provider: &str, key: &str) -> i64 {
        self.f.db.query_one(
            "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
             VALUES($1,$2,$3,$4) RETURNING id", &[&id,&provider,&key,&format!("{}-{id}-{key}",self.f.prefix)],
        ).await.unwrap().get(0)
    }
    pub(super) async fn grant(&self, id: i64, scope: &str) -> String {
        let grant = format!("test-unbind-{id}-{scope}");
        self.f.db.execute(
            "INSERT INTO public.mcp_oauth_grants(id,client_id,client_name,user_id,token_version,resource,scope,created_at,expires_at)
             VALUES($1,'fixture','fixture',$2,0,'https://example.invalid/mcp',$3,now(),now()+interval '1 day')",
            &[&grant,&id,&scope],
        ).await.unwrap();
        grant
    }
    pub(super) async fn open_grants(&self, id: i64) -> i64 {
        self.f.db.query_one("SELECT count(*) FROM public.mcp_oauth_grants WHERE user_id=$1 AND revoked_at IS NULL", &[&id]).await.unwrap().get(0)
    }
    async fn finish_unbind(self) {
        self.f.db.execute("DELETE FROM public.audit_logs WHERE actor_user_id=ANY($1) AND action='user.account_bindings.delete'", &[&self.f.users]).await.unwrap();
        self.f.db.execute("DELETE FROM public.pending_auth_sessions WHERE target_user_id=$1 AND session_token=$2", &[&self.id,&self.f.prefix]).await.unwrap();
        self.finish().await;
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn auth_precedes_provider_validation_and_absent_provider_preserves_sessions() {
    let b = Binding::writer(false).await;
    let session = b.password_login().await;
    b.grant(b.id, "user").await;
    let before = router_json_request(
        b.app.clone(),
        "DELETE",
        &format!("{ROOT}/unknown"),
        "",
        Value::Null,
    )
    .await;
    let unknown = b.remove("unknown").await;
    let email = b.remove("email").await;
    let absent = b.remove("linuxdo").await;
    let grants = b.open_grants(b.id).await;
    let refresh = b.refresh_after(&session.1).await;
    b.finish_unbind().await;
    assert_eq!(before.0, StatusCode::UNAUTHORIZED);
    for (status, body) in [unknown, email] {
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], 400);
        assert_eq!(body["reason"], "IDENTITY_PROVIDER_INVALID");
    }
    assert_eq!(absent.0, StatusCode::OK);
    assert_eq!(absent.1["data"]["oidc_bound"], true);
    assert_eq!(absent.1["data"]["linuxdo_bound"], false);
    assert_eq!(grants, 1);
    assert_eq!(refresh.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unbind_clears_owned_channels_and_grants_and_returns_the_updated_profile() {
    let mut b = Binding::writer(false).await;
    let (other, _, _) = b.f.user("user").await;
    let foreign = b.add_method(other, "oidc", "other").await;
    let extra = b.add_method(b.id, "oidc", "another").await;
    let retained = b.add_method(b.id, "wechat", "wechat").await;
    b.f.db.execute(
        "INSERT INTO public.auth_identity_channels(identity_id,provider_type,provider_key,channel,channel_app_id,channel_subject)
         SELECT id,provider_type,provider_key,'web','fixture',provider_subject FROM public.auth_identities WHERE id=ANY($1)",
        &[&vec![foreign,extra,retained]],
    ).await.unwrap();
    let pending:i64=b.f.db.query_one(
        "INSERT INTO public.pending_auth_sessions(session_token,intent,provider_type,provider_key,provider_subject,target_user_id,expires_at)
         VALUES($1::text,'bind_current_user','oidc','another',$1::text,$2,now()+interval '1 hour') RETURNING id", &[&b.f.prefix,&b.id],
    ).await.unwrap().get(0);
    b.f.db.execute("INSERT INTO public.identity_adoption_decisions(pending_auth_session_id,identity_id,adopt_avatar) VALUES($1,$2,true)", &[&pending,&extra]).await.unwrap();
    b.grant(b.id, "user").await;
    b.grant(b.id, "admin").await;
    b.grant(other, "user").await;
    let first = b.password_login().await;
    let second = b.password_login().await;
    let response = b.remove("%20OiDc%20").await;
    let access = router_json_request(
        b.app.clone(),
        "GET",
        "/api/v1/user/profile",
        &b.token,
        Value::Null,
    )
    .await;
    let refresh_a = b.refresh_after(&first.1).await;
    let refresh_b = b.refresh_after(&second.1).await;
    let state=b.f.db.query_one(
        "SELECT (SELECT count(*) FROM public.auth_identities WHERE user_id=$1 AND provider_type='oidc'),
           (SELECT count(*) FROM public.auth_identity_channels WHERE identity_id=ANY($2)),
           (SELECT count(*) FROM public.auth_identity_channels WHERE identity_id=$3),
           (SELECT count(*) FROM public.identity_adoption_decisions WHERE pending_auth_session_id=$4 AND identity_id IS NULL AND adopt_avatar),
           (SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND path=$5 AND action='user.account_bindings.delete'
             AND method='DELETE' AND status_code=200 AND auth_method='jwt' AND request_body='' AND credential_masked=''),
           (SELECT count(*) FROM public.mcp_oauth_grants WHERE user_id=$1 AND revoked_at IS NOT NULL)",
        &[&b.id,&vec![foreign,retained],&extra,&pending,&AUDIT_PATH],
    ).await.unwrap();
    let theirs = b.open_grants(other).await;
    let new = b.password_login().await;
    let again = b.remove("oidc").await;
    let fresh = b.refresh_after(&new.1).await;
    b.finish_unbind().await;
    assert_eq!(response.0, StatusCode::OK);
    let dto = &response.1["data"];
    assert_eq!(dto["oidc_bound"], false);
    assert_eq!(dto["auth_bindings"]["oidc"]["bound_count"], 0);
    assert_eq!(dto["wechat_bound"], true);
    assert_eq!(dto["email_bound"], true);
    assert!(dto.get("run_mode").is_none() && dto.get("password_hash").is_none());
    for (i, expected) in [0, 2, 0, 1, 1, 2].into_iter().enumerate() {
        assert_eq!(state.get::<_, i64>(i), expected, "column {i}");
    }
    assert_eq!(theirs, 1);
    assert_eq!(access.0, StatusCode::OK);
    assert_eq!(access.1["data"]["oidc_bound"], false);
    for refresh in [refresh_a, refresh_b] {
        assert_eq!(refresh.0, StatusCode::UNAUTHORIZED);
        assert_eq!(refresh.1["reason"], "REFRESH_TOKEN_INVALID");
    }
    assert_eq!(again.0, StatusCode::OK);
    assert_eq!(fresh.0, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_visible_email_is_not_necessarily_a_sign_in_method() {
    let b = Binding::writer(false).await;
    b.f.db
        .execute(
            "UPDATE public.users SET signup_source='oidc' WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    b.grant(b.id, "user").await;
    b.add_method(b.id, "oidc", "another").await;
    b.f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
        VALUES($1,'email','email',$2,jsonb_build_object('source','user_repo_update'))", &[&b.id,&b.email]).await.unwrap();
    let before = router_json_request(
        b.app.clone(),
        "GET",
        "/api/v1/user/profile",
        &b.token,
        Value::Null,
    )
    .await;
    let denied = b.remove("oidc").await;
    let preserved = b.open_grants(b.id).await;
    b.f.db.execute("UPDATE public.auth_identities SET metadata=jsonb_build_object('source',' auth_service_email_bind ') WHERE user_id=$1 AND provider_type='email'", &[&b.id]).await.unwrap();
    let allowed = b.remove("oidc").await;
    let after = b.open_grants(b.id).await;
    b.finish_unbind().await;
    let profile = &before.1["data"];
    assert_eq!(profile["email_bound"], true);
    assert_eq!(profile["identities"]["oidc"]["bound_count"], 2);
    assert_eq!(profile["identities"]["oidc"]["can_unbind"], false);
    assert_eq!(denied.0, StatusCode::CONFLICT);
    assert_eq!(denied.1["reason"], "IDENTITY_UNBIND_LAST_METHOD");
    assert_eq!(preserved, 1);
    assert_eq!(allowed.0, StatusCode::OK);
    assert_eq!(allowed.1["data"]["oidc_bound"], false);
    assert_eq!(after, 0);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_removals_cannot_erase_the_last_third_party_method() {
    let b = Binding::writer(true).await;
    b.add_method(b.id, "dingtalk", "dingtalk").await;
    b.f.db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
        VALUES($1,'email','email',$2,jsonb_build_object('source','auth_service_dual_write'))", &[&b.id,&b.email]).await.unwrap();
    let (a, c) = tokio::join!(b.remove("oidc"), b.remove("dingtalk"));
    let remaining:Vec<_>=b.f.db.query("SELECT provider_type FROM public.auth_identities WHERE user_id=$1 AND provider_type!='email'", &[&b.id]).await.unwrap();
    b.finish_unbind().await;
    let (success, conflict) = if a.0 == StatusCode::OK {
        (a, c)
    } else {
        (c, a)
    };
    assert_eq!(success.0, StatusCode::OK);
    assert_eq!(conflict.0, StatusCode::CONFLICT);
    assert_eq!(conflict.1["reason"], "IDENTITY_UNBIND_LAST_METHOD");
    assert_eq!(remaining.len(), 1);
    let name: &str = remaining[0].get(0);
    assert_eq!(
        success.1["data"]["identity_bindings"][name]["can_unbind"],
        false
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_blocked_grant_revocation_rolls_back_removal_and_keeps_refresh() {
    let mut b = Binding::writer(false).await;
    let login = b.password_login().await;
    let grant = b.grant(b.id, "user").await;
    let tx = b.f.db.transaction().await.unwrap();
    tx.query_one(
        "SELECT id FROM public.mcp_oauth_grants WHERE id=$1 FOR UPDATE",
        &[&grant],
    )
    .await
    .unwrap();
    let result = router_json_request(
        b.app.clone(),
        "DELETE",
        &format!("{ROOT}/oidc"),
        &b.token,
        Value::Null,
    )
    .await;
    tx.rollback().await.unwrap();
    let state=b.f.db.query_one("SELECT (SELECT count(*) FROM public.auth_identities WHERE user_id=$1 AND provider_type='oidc'),
          (SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND action='user.account_bindings.delete')", &[&b.id]).await.unwrap();
    let open = b.open_grants(b.id).await;
    let still_valid = b.refresh_after(&login.1).await;
    let retry = b.remove("oidc").await;
    b.finish_unbind().await;
    assert_eq!(result.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(state.get::<_, i64>(0), 1);
    assert_eq!(state.get::<_, i64>(1), 0);
    assert_eq!(open, 1);
    assert_eq!(still_valid.0, StatusCode::OK);
    assert_eq!(retry.0, StatusCode::OK);
}
