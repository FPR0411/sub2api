//! Opt-in HTTP parity tests for the current user's subscription views.
use super::*;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;

const ROOT: &str = "/api/v1/subscriptions";
const VIEWS: [&str; 4] = ["", "/active", "/progress", "/summary"];

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn empty_subscriptions_require_a_current_token_and_keep_array_shapes() {
    let mut f = Fixture::new().await;
    let responses = AssertUnwindSafe(async {
        let (id, email, version) = f.user("user").await;
        let current = signed_token(id, &email, "user", version);
        let stale = signed_token(id, &email, "user", version ^ 1);
        let mut responses = Vec::new();
        for view in VIEWS {
            let path = format!("{ROOT}{view}");
            responses.push((view, get(&path, &current).await, get(&path, &stale).await));
        }
        responses
    })
    .catch_unwind()
    .await;
    f.cleanup().await;
    let responses = responses.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    for (view, (status, body), (denied, reason)) in responses {
        assert_eq!(status, StatusCode::OK, "GET {ROOT}{view}");
        let data = if view == "/summary" {
            json!({"active_count":0,"total_used_usd":0.0,"subscriptions":[]})
        } else {
            json!([])
        };
        assert_eq!(body, json!({"code":0,"message":"success","data":data}));
        assert_eq!(denied, StatusCode::UNAUTHORIZED);
        assert_eq!(reason["code"], "TOKEN_REVOKED");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn own_subscriptions_localize_and_normalize_without_mutating_usage() {
    let mut f = Fixture::new().await;
    let mut groups = Vec::<i64>::new();
    let result = AssertUnwindSafe(async {
        let (id, email, version) = f.user("user").await;
        let (other, _, _) = f.user("user").await;
        let token = signed_token(id, &email, "user", version);
        for suffix in ["active", "expired", "suspended", "deleted", "short"] {
            let row = f.db.query_one(
                r#"INSERT INTO public.groups(name,subscription_type,i18n,daily_limit_usd,weekly_limit_usd,monthly_limit_usd)
                   VALUES($1,'subscription','{"zh":{"name":"本地订阅","description":"说明"}}',5,10,100) RETURNING id"#,
                &[&format!("{}-{suffix}", f.prefix)],
            ).await.unwrap();
            groups.push(row.get(0));
        }
        let row = f.db.query_one(
            "INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at,created_at,
               daily_window_start,weekly_window_start,monthly_window_start,daily_usage_usd,weekly_usage_usd,monthly_usage_usd,notes)
             VALUES($1,$2,now()-interval '10 days',now()+interval '36 hours',now()-interval '10 days',
               now()-interval '2 days',now()-interval '8 days',now()-interval '10 days',8,2.5,25,'admin-only') RETURNING id",
            &[&id,&groups[0]],
        ).await.unwrap();
        let active: i64 = row.get(0);
        f.db.execute(
            "INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at,status,deleted_at,created_at) VALUES
             ($1,$2,now()-interval '3 days',now()-interval '1 hour','active',NULL,now()-interval '3 days'),
             ($1,$3,now()-interval '2 days',now()+interval '2 days','suspended',NULL,now()-interval '2 days'),
             ($1,$4,now(),now()+interval '1 day','active',now(),now()),
             ($5,$2,now(),now()+interval '1 day','active',NULL,now())",
            &[&id,&groups[1],&groups[2],&groups[3],&other],
        ).await.unwrap();
        f.db.execute(
            "INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at,daily_window_start,daily_usage_usd,monthly_usage_usd)
             VALUES($1,$2,now()-interval '12 hours',now()+interval '12 hours',now()-interval '12 hours',1.5,3.5)",
            &[&id,&groups[4]],
        ).await.unwrap();
        let mut views = Vec::<Value>::new();
        for view in VIEWS {
            let path = format!("{ROOT}{view}?user_id={other}");
            let (status, body) = get_in_language(&path, &token, "zh-CN").await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(body["code"], 0);
            views.push(body["data"].clone());
        }
        let [all, current, progress, summary] = views.as_slice() else { unreachable!() };
        assert_eq!(all.as_array().unwrap().len(), 4);
        assert_eq!(all[1]["status"], "suspended");
        assert_eq!(all[2]["status"], "expired");
        assert_eq!(current, &json!([all[0], all[3]]));
        let sub = &current[1];
        assert_eq!(sub["id"], active);
        assert_eq!(sub["user_id"], id);
        assert_eq!(sub["group"]["name"], "本地订阅");
        assert_eq!(sub["group"]["description"], "说明");
        assert!(sub["group"].get("i18n").is_none());
        for key in ["notes", "assigned_by", "assigned_at", "assigned_by_user", "user"] {
            assert!(sub.get(key).is_none());
        }
        for window in ["daily", "weekly"] {
            assert_eq!(sub.get(format!("{window}_window_start")), Some(&Value::Null));
            assert_eq!(sub[format!("{window}_usage_usd")].as_f64(), Some(0.0));
        }
        assert_eq!(progress.as_array().unwrap().len(), 2);
        let short = &progress[0]["progress"];
        assert_eq!(short["daily"]["resets_at"], current[0]["expires_at"]);
        assert_eq!(short["daily"]["used_usd"], 1.5);
        assert!(short.get("monthly").is_none());
        assert_eq!(&progress[1]["subscription"], sub);
        let p = &progress[1]["progress"];
        assert_eq!(p["id"], active);
        assert_eq!(p["group_name"], "本地订阅");
        assert_eq!(p["expires_in_days"], 2);
        // Go calculates progress from the raw row, not the normalized list DTO.
        assert_eq!(p["daily"]["used_usd"].as_f64(), Some(8.0));
        assert_eq!(p["daily"]["remaining_usd"].as_f64(), Some(0.0));
        assert_eq!(p["daily"]["percentage"].as_f64(), Some(100.0));
        assert_eq!(p["weekly"]["resets_in_seconds"], 0);
        assert_eq!(p["monthly"]["percentage"].as_f64(), Some(25.0));
        assert_eq!(summary["active_count"], 2);
        assert_eq!(summary["total_used_usd"], 28.5);
        let item = &summary["subscriptions"][1];
        assert_eq!(item["id"], active);
        assert_eq!(item["group_name"], "本地订阅");
        assert_eq!(item["daily_limit_usd"].as_f64(), Some(5.0));
        assert!(item.get("daily_used_usd").is_none());
        assert!(!item["expires_at"].as_str().unwrap().contains('.'));
        let row = f.db.query_one(
            "SELECT daily_usage_usd=8 AND weekly_usage_usd=2.5 AND daily_window_start IS NOT NULL FROM public.user_subscriptions WHERE id=$1",
            &[&active],
        ).await.unwrap();
        assert!(row.get::<_, bool>(0));
    })
    .catch_unwind()
    .await;
    let subs_cleanup =
        f.db.execute(
            "DELETE FROM public.user_subscriptions WHERE user_id=ANY($1)",
            &[&f.users],
        )
        .await;
    let groups_cleanup =
        f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
            .await;
    f.cleanup().await;
    subs_cleanup.unwrap();
    groups_cleanup.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
