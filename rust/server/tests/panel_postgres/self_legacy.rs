//! Provider-specific pending actions must not accept another provider's session.
use super::*;
use axum::http::header::{CACHE_CONTROL, COOKIE, RETRY_AFTER, SET_COOKIE};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;

const BIND: &str = "/api/v1/auth/oauth/linuxdo/bind-login";
const CREATE: &str = "/api/v1/auth/oauth/linuxdo/create-account";
const PENDING_BIND: &str = "/api/v1/auth/oauth/pending/bind-login";
const PENDING_CREATE: &str = "/api/v1/auth/oauth/pending/create-account";

async fn post(
    app: &axum::Router,
    path: &str,
    cookies: &str,
    body: &str,
) -> axum::response::Response {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header(COOKIE, cookies)
        .extension(ConnectInfo(
            "127.0.0.1:53001".parse::<SocketAddr>().unwrap(),
        ))
        .body(Body::from(body.to_owned()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn check(
    app: &axum::Router,
    path: &str,
    cookies: &str,
    body: &str,
    status: u16,
    clear: bool,
) -> Value {
    let response = post(app, path, cookies, body).await;
    assert_eq!(response.status().as_u16(), status, "{path}");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers().get_all(SET_COOKIE).iter().count(),
        if clear { 2 } else { 0 }
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(data.get("access_token").is_none() && data.get("refresh_token").is_none());
    data
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn linuxdo_requires_both_cookies_before_provider_and_never_consumes_foreign_session() {
    let mut f = Fixture::new().await;
    let app = application(panel_config()).unwrap();
    let token = format!("{}-legacy", f.prefix);
    let session = format!("oauth_pending_session={}", B64.encode(&token));
    let cookies = format!(
        "{session}; oauth_pending_browser_session={}",
        B64.encode("synthetic-browser")
    );
    let wrong = format!(
        "{session}; oauth_pending_browser_session={}",
        B64.encode("other-browser")
    );
    let form =
        json!({"email":"person@example.invalid","password":"fixture-only","provider":"linuxdo",
        "pending_auth_token":token,"browser_session_key":"synthetic-browser"})
        .to_string();
    let id:i64=f.db.query_one("INSERT INTO public.pending_auth_sessions
        (session_token,intent,provider_type,provider_key,provider_subject,browser_session_key,expires_at,local_flow_state,upstream_identity_claims)
        VALUES($1,'login','oidc','fixture','synthetic','synthetic-browser',now()+interval '5 minutes','{}','{}') RETURNING id", &[&token]).await.unwrap().get(0);
    let result=AssertUnwindSafe(async {
        for (legacy,pending) in [(BIND,PENDING_BIND),(CREATE,PENDING_CREATE)] {
            check(&app,legacy,"","{}",400,false).await;
            assert_eq!(check(&app,legacy,"",&form,404,true).await["reason"],"PENDING_AUTH_SESSION_NOT_FOUND");
            for header in [&session,&wrong] {
                assert_eq!(check(&app,legacy,header,&form,401,true).await["reason"],"PENDING_AUTH_BROWSER_MISMATCH");
            }
            let denied=check(&app,legacy,&cookies,&form,400,false).await;
            assert_eq!(denied["message"],"Pending oauth session provider mismatch");
            assert_eq!(check(&app,pending,&cookies,&form,501,false).await["reason"],"PENDING_AUTH_COMPLETION_UNSUPPORTED");
        }
        f.db.execute(r#"UPDATE public.pending_auth_sessions SET local_flow_state='{"completion_response":{"step":"bind_login_required"}}' WHERE id=$1"#, &[&id]).await.unwrap();
        assert_eq!(check(&app,CREATE,&cookies,&form,400,false).await["reason"],"PENDING_AUTH_SESSION_INVALID");
        f.db.execute("UPDATE public.pending_auth_sessions SET provider_type='linuxdo',provider_key='linuxdo',local_flow_state='{}' WHERE id=$1 AND consumed_at IS NULL", &[&id]).await.unwrap();
        for path in [BIND,CREATE] {
            assert_eq!(check(&app,path,&cookies,&form,501,false).await["reason"],"PENDING_AUTH_COMPLETION_UNSUPPORTED");
        }
    }).catch_unwind().await;
    f.db.execute(
        "DELETE FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2",
        &[&id, &token],
    )
    .await
    .unwrap();
    f.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn complete_registration_matches_provider_specific_forms_and_browser_status() {
    let mut f = Fixture::new().await;
    let app = application(panel_config()).unwrap();
    let token = format!("{}-complete", f.prefix);
    let session = format!("oauth_pending_session={}", B64.encode(&token));
    let cookies = format!(
        "{session}; oauth_pending_browser_session={}",
        B64.encode("synthetic-browser")
    );
    let id:i64 = f.db.query_one("INSERT INTO public.pending_auth_sessions
        (session_token,intent,provider_type,provider_key,provider_subject,browser_session_key,expires_at,resolved_email)
        VALUES($1,'login','email','fixture','synthetic','synthetic-browser',now()+interval '5 minutes','user@example.invalid') RETURNING id", &[&token]).await.unwrap().get(0);
    let result = AssertUnwindSafe(async {
        for provider in ["github", "google", "linuxdo", "wechat", "oidc", "dingtalk"] {
            let email = matches!(provider, "github" | "google");
            let path = format!("/api/v1/auth/oauth/{provider}/complete-registration");
            let password = r#"{"password":"测试密码六字"}"#;
            let invite = r#"{"invitation_code":"fixture","adopt_display_name":true}"#;
            let (valid, invalid) = if email {(password,invite)} else {(invite,password)};
            let rejected = check(&app,&path,"",invalid,400,false).await;
            if email {assert_eq!(rejected["code"],400);} else {assert_eq!(rejected["error"],"INVALID_REQUEST");}
            assert_eq!(check(&app,&path,"",valid,404,true).await["reason"],"PENDING_AUTH_SESSION_NOT_FOUND");
            assert_eq!(check(&app,&path,&session,valid,401,true).await["reason"],"PENDING_AUTH_BROWSER_MISMATCH");
            let update = "UPDATE public.pending_auth_sessions SET provider_type=$2,local_flow_state=$3::text::jsonb WHERE id=$1 AND consumed_at IS NULL";
            assert_eq!(f.db.execute(update,&[&id,&"email",&"{}"] ).await.unwrap(),1);
            assert_eq!(check(&app,&path,&cookies,valid,400,false).await["message"],"Pending oauth session provider mismatch");
            let blocked = r#"{"completion_response":{"step":"bind_login_required"}}"#;
            assert_eq!(f.db.execute(update,&[&id,&provider,&blocked]).await.unwrap(),1);
            assert_eq!(check(&app,&path,&cookies,valid,400,false).await["reason"],"PENDING_AUTH_SESSION_INVALID");
            if !email {
                let choice = r#"{"completion_response":{"step":"email_required","create_account_allowed":true,"redirect":"/dashboard","access_token":"redacted","private_field":true,"refresh_token":"redacted"}}"#;
                assert_eq!(f.db.execute(update,&[&id,&provider,&choice]).await.unwrap(),1);
                let body = check(&app,&path,&cookies,valid,200,false).await;
                assert_eq!(body,json!({"provider":provider,"intent":"login","auth_result":"pending_session","email":"user@example.invalid","step":"choose_account_action_required","adoption_required":true,"create_account_allowed":true,"redirect":"/dashboard"}));
            }
        }
        assert!(f.db.query_one("SELECT consumed_at IS NULL FROM public.pending_auth_sessions WHERE id=$1", &[&id]).await.unwrap().get::<_,bool>(0));
    }).catch_unwind().await;
    f.db.execute(
        "DELETE FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2",
        &[&id, &token],
    )
    .await
    .unwrap();
    f.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn pending_exchange_preserves_nonterminal_completion_states() {
    let mut f = Fixture::new().await;
    let app = application(panel_config()).unwrap();
    let token = format!("{}-states", f.prefix);
    let cookies = format!(
        "oauth_pending_session={}; oauth_pending_browser_session={}",
        B64.encode(&token),
        B64.encode("synthetic-browser")
    );
    let id: i64 = f
        .db
        .query_one(
            "INSERT INTO public.pending_auth_sessions
             (session_token,intent,provider_type,provider_key,provider_subject,browser_session_key,expires_at,resolved_email,redirect_to)
             VALUES($1,'login','oidc','fixture','synthetic','synthetic-browser',now()+interval '5 minutes','user@example.invalid','/dashboard') RETURNING id",
            &[&token],
        )
        .await
        .unwrap()
        .get(0);
    for (state, expected) in [
        (
            json!({"completion_response":{"error":"invitation_required","redirect":"/dashboard","access_token":"secret"}}),
            json!({"error":"invitation_required","redirect":"/dashboard"}),
        ),
        (
            json!({"completion_response":{"requires_email_completion":true,"step":"email_completion","redirect":"/dashboard"}}),
            json!({"requires_email_completion":true,"step":"email_completion","redirect":"/dashboard"}),
        ),
        (
            json!({"completion_response":{"step":"bind_login_required","redirect":"/dashboard"}}),
            json!({"step":"bind_login_required","redirect":"/dashboard"}),
        ),
    ] {
        let state = state.to_string();
        f.db.execute(
            "UPDATE public.pending_auth_sessions SET local_flow_state=$2::text::jsonb WHERE id=$1",
            &[&id, &state],
        )
        .await
        .unwrap();
        let body = check(
            &app,
            "/api/v1/auth/oauth/pending/exchange",
            &cookies,
            "{}",
            200,
            false,
        )
        .await;
        assert_eq!(body["data"], expected);
    }
    f.db.execute(
        "DELETE FROM public.pending_auth_sessions WHERE id=$1",
        &[&id],
    )
    .await
    .unwrap();
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn legacy_signup_policy_persists_one_chooser_and_preserves_the_flow() {
    let mut f = Fixture::new().await;
    let app = application(panel_config()).unwrap();
    let token = format!("{}-policy", f.prefix);
    let cookies = format!(
        "oauth_pending_session={}; oauth_pending_browser_session={}",
        B64.encode(&token),
        B64.encode("synthetic-browser")
    );
    let keys = vec!["force_email_on_third_party_signup", "email_verify_enabled"];
    let saved =
        f.db.query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&keys],
        )
        .await
        .unwrap();
    let id:i64 = f.db.query_one("INSERT INTO public.pending_auth_sessions
        (session_token,intent,provider_type,provider_key,provider_subject,browser_session_key,expires_at,resolved_email,redirect_to)
        VALUES($1,'login','oidc','fixture','synthetic','synthetic-browser',now()+interval '5 minutes','user@example.invalid','/dashboard') RETURNING id", &[&token]).await.unwrap().get(0);
    let result = AssertUnwindSafe(async {
        let path = "/api/v1/auth/oauth/oidc/complete-registration";
        let form = r#"{"invitation_code":"synthetic"}"#;
        for (force,verify,why) in [(true,true,"force_email_on_signup"),(false,true,"email_verification_required")] {
            for (key,value) in keys.iter().zip([force,verify]) {
                f.db.execute("INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[key,&value.to_string()]).await.unwrap();
            }
            f.db.execute(r#"UPDATE public.pending_auth_sessions SET local_flow_state='{"keep":"yes","completion_response":{"token_type":"Bearer","access_token":"redacted","refresh_token":"redacted","expires_in":10,"suggested_display_name":"Upstream Name","suggested_avatar_url":"https://linuxdo.example/avatar.png"}}' WHERE id=$1"#, &[&id]).await.unwrap();
            let expected = json!({"provider":"oidc","intent":"login","auth_result":"pending_session","email":"user@example.invalid","resolved_email":"user@example.invalid","redirect":"/dashboard","step":"choose_account_action_required","choice_reason":why,"adoption_required":true,"create_account_allowed":true,"force_email_on_signup":force,"suggested_display_name":"Upstream Name","suggested_avatar_url":"https://linuxdo.example/avatar.png"});
            let (one,two) = tokio::join!(check(&app,path,&cookies,form,200,false),check(&app,path,&cookies,form,200,false));
            assert_eq!(one,expected);
            assert_eq!(two,expected);
            let row = f.db.query_one("SELECT xmin::text,local_flow_state::text,consumed_at IS NULL AND target_user_id IS NULL FROM public.pending_auth_sessions WHERE id=$1", &[&id]).await.unwrap();
            let state:Value = serde_json::from_str(row.get(1)).unwrap();
            let mut persisted = expected.clone();
            for key in ["provider","intent","auth_result"] { persisted.as_object_mut().unwrap().remove(key); }
            assert_eq!(state,json!({"keep":"yes","completion_response":persisted}));
            assert!(row.get::<_,bool>(2));
            assert_eq!(check(&app,path,&cookies,form,200,false).await,expected);
            for decision in ["{}", r#"{"adopt_avatar":true,"adopt_display_name":false}"#] {
                let preview = check(&app, "/api/v1/auth/oauth/pending/exchange", &cookies, decision, 200, false).await;
                assert_eq!(preview["data"], persisted);
            }
            assert_eq!(f.db.query_one("SELECT xmin::text FROM public.pending_auth_sessions WHERE id=$1", &[&id]).await.unwrap().get::<_,String>(0),row.get::<_,String>(0));
        }
    }).catch_unwind().await;
    let tx = f.db.transaction().await.unwrap();
    tx.execute(
        "DELETE FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2",
        &[&id, &token],
    )
    .await
    .unwrap();
    let existed: Vec<&str> = saved.iter().map(|row| row.get(0)).collect();
    tx.execute(
        "DELETE FROM public.settings WHERE key=ANY($1) AND NOT(key=ANY($2))",
        &[&keys, &existed],
    )
    .await
    .unwrap();
    for row in &saved {
        tx.execute(
            "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
            &[
                &row.get::<_, &str>(0),
                &row.get::<_, &str>(1),
                &row.get::<_, SystemTime>(2),
            ],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    f.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn legacy_actions_have_independent_rate_limits_before_json() {
    let _fixture = Fixture::new().await;
    let app = application(panel_config()).unwrap();
    for (path, limit) in [
        (BIND, 20),
        (CREATE, 10),
        ("/api/v1/auth/oauth/wechat/bind-login", 20),
        ("/api/v1/auth/oauth/wechat/create-account", 10),
        ("/api/v1/auth/oauth/oidc/bind-login", 20),
        ("/api/v1/auth/oauth/oidc/create-account", 10),
        ("/api/v1/auth/oauth/dingtalk/bind-login", 20),
        ("/api/v1/auth/oauth/dingtalk/create-account", 10),
        (PENDING_BIND, 10),
        (PENDING_CREATE, 10),
        ("/api/v1/auth/oauth/github/complete-registration", 10),
        ("/api/v1/auth/oauth/google/complete-registration", 10),
        ("/api/v1/auth/oauth/linuxdo/complete-registration", 10),
        ("/api/v1/auth/oauth/wechat/complete-registration", 10),
        ("/api/v1/auth/oauth/oidc/complete-registration", 10),
        ("/api/v1/auth/oauth/dingtalk/complete-registration", 10),
    ] {
        for _ in 0..limit {
            check(&app, path, "", "{", 400, false).await;
        }
        let response = post(&app, path, "", "{").await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_eq!(response.headers()[RETRY_AFTER], "60");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn legacy_provider_is_fixed_by_route_after_browser_and_registration_checks() {
    let mut f = Fixture::new().await;
    let app = application(panel_config()).unwrap();
    let token = format!("{}-legacy-providers", f.prefix);
    let session = format!("oauth_pending_session={}", B64.encode(&token));
    let header = |key: &str| {
        format!(
            "{session}; oauth_pending_browser_session={}",
            B64.encode(key)
        )
    };
    let cookies = header("synthetic-browser");
    let wrong = header("wrong-browser");
    let id:i64 = f.db.query_one("INSERT INTO public.pending_auth_sessions
        (session_token,intent,provider_type,provider_key,provider_subject,browser_session_key,expires_at)
        VALUES($1,'login','linuxdo','fixture','synthetic','synthetic-browser',now()+interval '5 minutes') RETURNING id", &[&token]).await.unwrap().get(0);
    let result = AssertUnwindSafe(async {
        for provider in ["wechat", "oidc", "dingtalk", "linuxdo"] {
            let foreign = if provider == "linuxdo" { "oidc" } else { "linuxdo" };
            let update = "UPDATE public.pending_auth_sessions SET provider_type=$2,provider_key=$3,local_flow_state='{}' WHERE id=$1 AND consumed_at IS NULL";
            let create = format!("/api/v1/auth/oauth/{provider}/create-account");
            for path in [&create, &format!("/api/v1/auth/oauth/{provider}/bind-login")] {
                assert_eq!(f.db.execute(update, &[&id, &foreign, &provider]).await.unwrap(),1);
                let form = json!({"email":"person@example.invalid","password":"fixture-only",
                    "provider_type":provider,"provider":provider,"pending_auth_token":token,
                    "browser_session_key":"synthetic-browser"}).to_string();
                assert_eq!(check(&app,path,"",&form,404,true).await["reason"],"PENDING_AUTH_SESSION_NOT_FOUND");
                for cookie in [&session, &wrong] {
                    assert_eq!(check(&app,path,cookie,&form,401,true).await["reason"],"PENDING_AUTH_BROWSER_MISMATCH");
                }
                assert_eq!(check(&app,path,&cookies,&form,400,false).await["message"],"Pending oauth session provider mismatch");
                if path == &create {
                    f.db.execute(r#"UPDATE public.pending_auth_sessions SET local_flow_state='{"completion_response":{"step":"bind_login_required"}}' WHERE id=$1"#, &[&id]).await.unwrap();
                    assert_eq!(check(&app,path,&cookies,&form,400,false).await["reason"],"PENDING_AUTH_SESSION_INVALID");
                }
                assert_eq!(f.db.execute(update, &[&id, &provider, &foreign]).await.unwrap(),1);
                let forged = json!({"email":"person@example.invalid","password":"fixture-only","provider_type":foreign,"provider":foreign}).to_string();
                assert_eq!(check(&app,path,&cookies,&forged,501,false).await["reason"],"PENDING_AUTH_COMPLETION_UNSUPPORTED");
            }
        }
        assert!(f.db.query_one("SELECT consumed_at IS NULL FROM public.pending_auth_sessions WHERE id=$1", &[&id]).await.unwrap().get::<_,bool>(0));
    }).catch_unwind().await;
    f.db.execute(
        "DELETE FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2",
        &[&id, &token],
    )
    .await
    .unwrap();
    f.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
