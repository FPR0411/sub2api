use super::*;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;

const LIST: &str = "/api/v1/user/passkeys";

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn passkeys_authenticate_before_validation_and_require_deployment_opt_in() {
    let mut f = Fixture::new().await;
    let result = AssertUnwindSafe(async {
        let (id, email, version) = f.user("user").await;
        let token = signed_token(id, &email, "user", version);
        let router = application(panel_config()).unwrap();
        for (method, path) in [
            ("GET", LIST),
            ("PATCH", "/api/v1/user/passkeys/0"),
            ("DELETE", "/api/v1/user/passkeys/abc"),
        ] {
            let (status, body) =
                router_json_request(router.clone(), method, path, "", json!({})).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(body["code"], "UNAUTHORIZED");
        }
        for (method, path) in [
            ("GET", LIST),
            ("PATCH", "/api/v1/user/passkeys/1"),
            ("DELETE", "/api/v1/user/passkeys/1"),
        ] {
            let (status, body) = router_json_request(
                router.clone(),
                method,
                path,
                &token,
                json!({"name":"device"}),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(body["reason"], "PASSKEY_DISABLED");
        }
        for raw in ["0", "-1", "abc", "9223372036854775808"] {
            let path = format!("{LIST}/{raw}");
            let (status, body) =
                router_json_request(router.clone(), "DELETE", &path, &token, json!({})).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body, json!({"code":400,"message":"Invalid passkey ID"}));
        }
        let (status, body) = router_json_request(
            router,
            "PATCH",
            &format!("{LIST}/1"),
            &token,
            json!({"name":" 　"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({"code":400,"message":"Passkey name is required"})
        );
    })
    .catch_unwind()
    .await;
    f.cleanup().await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn passkeys_project_only_owned_summaries_and_require_password_for_removal() {
    let mut f = Fixture::new().await;
    let result = AssertUnwindSafe(async {
        let (id, email, _) = f.user("user").await;
        let (other, _, _) = f.user("user").await;
        let password = "  synthetic-passkey-password  ";
        let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
        let hash = worker.hash(password.as_bytes()).await.unwrap();
        f.db.execute(
            "UPDATE public.users SET password_hash=$2,totp_enabled=true WHERE id=$1",
            &[&id, &hash.expose_hash()],
        ).await.unwrap();
        let version = derived_token_version(&email, hash.expose_hash(), 0);
        let token = signed_token(id, &email, "user", version);
        let mut config = panel_config();
        config.panel.as_mut().unwrap().webauthn_enabled = true;
        let router = application(config).unwrap();
        let list = || panel_router_request(router.clone(), axum::http::Method::GET, LIST, &token, "");
        let empty = list().await;
        assert_eq!(empty.0, StatusCode::OK);
        assert_eq!(empty.1["data"], json!([]));
        for owner in [id, other] {
            let handle = format!("{}-handle-{owner}", f.prefix).into_bytes();
            f.db.execute(
                "INSERT INTO public.passkey_user_handles(user_id,user_handle) VALUES($1,$2)",
                &[&owner, &handle],
            ).await.unwrap();
        }
        let mut ids = Vec::new();
        for (owner, name, synced) in [(id, "first", false), (id, "second", true), (other, "other", false)] {
            let key = format!("{}-{name}", f.prefix).into_bytes();
            let row = f.db.query_one(
                "INSERT INTO public.passkey_credentials(user_id,credential_id,name,credential_data,created_at,last_used_at)
                 VALUES($1,$2,$3,jsonb_build_object('flags',jsonb_build_object('backupState',$4::boolean,'backupEligible',true)),
                 '2025-03-04T05:06:07Z',CASE WHEN $4 THEN '2025-03-06T07:08:09.1234Z'::timestamptz END) RETURNING id",
                &[&owner, &key, &name, &synced],
            ).await.unwrap();
            ids.push(row.get::<_, i64>(0));
        }
        let rows = list().await;
        assert_eq!(rows.0, StatusCode::OK);
        assert_eq!(rows.1["data"], json!([
            {"id":ids[1],"name":"second","created_at":"2025-03-04T05:06:07Z","last_used_at":"2025-03-06T07:08:09.1234Z","backup":true},
            {"id":ids[0],"name":"first","created_at":"2025-03-04T05:06:07Z","backup":false}
        ]));
        let change = async |method: &str, key: i64, data: Value| {
            router_json_request(router.clone(), method, &format!("{LIST}/{key}"), &token, data).await
        };
        for method in ["PATCH", "DELETE"] {
            let denied = change(method, ids[2], json!({"name":"new","password":password,"user_id":other})).await;
            assert_eq!(denied.0, StatusCode::NOT_FOUND);
            assert_eq!(denied.1["reason"], "PASSKEY_NOT_FOUND");
        }
        let name = "🔑".repeat(100);
        let renamed = change("PATCH", ids[1], json!({"name":format!("  {name}x  ")})).await;
        assert_eq!(renamed.0, StatusCode::OK);
        assert_eq!(renamed.1["data"], json!({"success":true}));
        assert_eq!(list().await.1["data"][0]["name"], name);
        for (payload, reason) in [
            (json!({"code":"123456"}), "PASSWORD_REQUIRED"),
            (json!({"password":true}), "PASSWORD_REQUIRED"),
            (json!({"password":password.trim()}), "PASSWORD_INCORRECT"),
        ] {
            let denied = change("DELETE", ids[1], payload).await;
            assert_eq!(denied.0, StatusCode::BAD_REQUEST);
            assert_eq!(denied.1["reason"], reason);
        }
        let removed = change("DELETE", ids[1], json!({"password":password})).await;
        assert_eq!(removed.0, StatusCode::OK);
        assert_eq!(removed.1["data"], json!({"success":true}));
        assert_eq!(list().await.1["data"], json!([rows.1["data"][1]]));
        let untouched = f.db.query_one("SELECT name FROM public.passkey_credentials WHERE id=$1 AND user_id=$2", &[&ids[2], &other]).await.unwrap();
        assert_eq!(untouched.get::<_, String>(0), "other");
        let audits = f.db.query(
            "SELECT action, method, extra::text FROM public.audit_logs WHERE actor_user_id=$1
             AND path='/api/v1/user/passkeys/:id' AND status_code=200 ORDER BY id",
            &[&id],
        ).await.unwrap();
        assert_eq!(audits.len(), 2);
        for (row, action, method) in [
            (&audits[0], "user.passkeys.update", "PATCH"),
            (&audits[1], "user.passkeys.delete", "DELETE"),
        ] {
            assert_eq!(row.get::<_, String>(0), action);
            assert_eq!(row.get::<_, String>(1), method);
            assert_eq!(serde_json::from_str::<Value>(row.get::<_, &str>(2)).unwrap(), json!({"params":{"id":ids[1].to_string()}}));
        }
        f.db.execute(
            "INSERT INTO public.passkey_credentials(user_id,credential_id,credential_data)
             SELECT $1,convert_to($2::text || '-' || n::text,'UTF8'),'{}'::jsonb FROM generate_series(1,1024) n",
            &[&id, &f.prefix],
        ).await.unwrap();
        let over_limit = list().await;
        assert_eq!(over_limit.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(over_limit.1.get("data").is_none());
    }).catch_unwind().await;
    let audit_cleanup = f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=ANY($1) AND path='/api/v1/user/passkeys/:id'",
        &[&f.users],
    ).await;
    // Both passkey tables reference users ON DELETE CASCADE (migration 191).
    f.cleanup().await;
    audit_cleanup.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
