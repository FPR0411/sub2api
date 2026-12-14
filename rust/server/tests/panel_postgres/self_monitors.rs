use super::*;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;

const V1: &str = "/api/v1/channel-monitors";
const V2: &str = "/api/v1/channel-monitor-v2";

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn all_monitor_reads_require_panel_authentication() {
    let _fixture = Fixture::new().await;
    for suffix in [
        "channel-monitors",
        "channel-monitors/1/status",
        "channel-monitor-v2/dimensions",
        "channel-monitor-v2/snapshot",
        "channel-monitor-v2/models",
        "channel-monitor-v2/matrix",
        "channel-monitor-v2/errors",
        "channel-monitor-v2/users",
    ] {
        let (status, _) = get(&format!("/api/v1/{suffix}"), "invalid").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{suffix}");
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL; serial monitor settings fixture"]
async fn monitor_gates_projection_and_scoped_passive_rollups() {
    let mut f = Fixture::new().await;
    f.db.batch_execute("SELECT pg_advisory_lock(1485067882);
        CREATE TEMP TABLE old_monitor_settings AS SELECT * FROM public.settings WHERE key IN
        ('channel_monitor_enabled','channel_monitor_mode','channel_monitor_show_quota',
         'channel_monitor_hide_throughput','channel_monitor_hide_user_ranking');
        CREATE TEMP TABLE old_monitor_config AS SELECT * FROM public.channel_monitor_v2_config WHERE id=1;
        CREATE TEMP TABLE old_monitor_watermark AS SELECT * FROM public.channel_monitor_v2_watermarks WHERE id=1;").await.unwrap();
    let mut groups = Vec::<i64>::new();
    let mut monitors = Vec::<i64>::new();
    let result = AssertUnwindSafe(async {
        let (uid, email, version) = f.user("user").await;
        let token = signed_token(uid, &email, "user", version);
        let db = &f.db;
        setting(db, "channel_monitor_enabled", "false").await;
        assert_eq!(ok(V1, &token).await, json!({"items":[]}));
        let bad = format!("{V1}/bad/status");
        assert_eq!(get(&bad, &token).await.1["reason"], "CHANNEL_MONITOR_NOT_FOUND");
        let snapshot = format!("{V2}/snapshot");
        let denied = get(&snapshot, &token).await;
        assert_eq!(denied.0, StatusCode::FORBIDDEN);
        assert_eq!(denied.1["reason"], "CHANNEL_MONITOR_DISABLED");
        setting(db, "channel_monitor_enabled", "true").await;
        setting(db, "channel_monitor_mode", "v1").await;
        setting(db, "channel_monitor_show_quota", "false").await;
        assert_eq!(get(&bad, &token).await.1["reason"], "INVALID_MONITOR_ID");
        assert_eq!(get(&snapshot, &token).await.1["reason"], "CHANNEL_MONITOR_MODE_MISMATCH");
        for enabled in [true, false] {
            monitors.push(db.query_one(r#"INSERT INTO public.channel_monitors
                (name,provider,endpoint,api_key_encrypted,primary_model,extra_models,interval_seconds,created_by,enabled)
                VALUES($1,'openai','https://private.invalid','private-marker','main','["extra"]',60,$2,$3) RETURNING id"#,
                &[&format!("{}-{enabled}", f.prefix), &uid, &enabled]).await.unwrap().get(0));
        }
        let id = monitors[0];
        db.execute(r#"INSERT INTO public.channel_monitor_histories
            (monitor_id,model,status,latency_ms,ping_latency_ms,message,checked_at,quota) VALUES
            ($1,'main','failed',51,NULL,'private-marker',now()-interval '1 hour',NULL),
            ($1,'main','degraded',100,8,'private-marker',now(),'{"success":true,"source":"usage","balance":12,"private":"private-marker"}'),
            ($1,'main','failed',40,NULL,'',now()-interval '16 days',NULL)"#, &[&id]).await.unwrap();
        let list = ok(V1, &token).await;
        let rows = list["items"].as_array().unwrap();
        assert!(!rows.iter().any(|r| r["id"] == monitors[1]));
        let row = rows.iter().find(|r| r["id"] == id).unwrap();
        assert_eq!(row["primary_status"], "degraded");
        assert_eq!(row["primary_ping_latency_ms"], 8);
        assert_eq!(row["timeline"][0]["latency_ms"], 100);
        assert_eq!(row["availability_7d"].as_f64(), Some(50.0));
        assert_eq!(row["extra_models"][0]["status"], "");
        assert!(row.get("latest_quota").is_none());
        assert!(!row.to_string().contains("private"));
        let detail = ok(&format!("{V1}/{id}/status"), &token).await;
        assert_eq!(detail["models"][0]["avg_latency_7d_ms"], 75);
        assert!(detail["models"][0]["availability_30d"].as_f64().unwrap() < 34.0);
        assert_eq!(get(&format!("{V1}/{}/status", monitors[1]), &token).await.0, StatusCode::NOT_FOUND);
        setting(db, "channel_monitor_show_quota", "true").await;
        let list = ok(V1, &token).await;
        let row = list["items"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap();
        assert_eq!(row["latest_quota"]["balance"].as_f64(), Some(12.0));
        assert!(!row.to_string().contains("private"));

        setting(db, "channel_monitor_mode", "v2").await;
        setting(db, "channel_monitor_hide_throughput", "true").await;
        setting(db, "channel_monitor_hide_user_ranking", "false").await;
        assert_eq!(ok(V1, &token).await, json!({"items":[]}));
        for path in ["models?range=1h", "matrix?group_by=user", "users?group_id=1,0"] {
            assert_eq!(get(&format!("{V2}/{path}"), &token).await.0, StatusCode::BAD_REQUEST);
        }
        for tag in ["allowed", "forbidden"] {
            groups.push(db.query_one("INSERT INTO public.groups(name,platform,is_exclusive) VALUES($1,'openai',true) RETURNING id",
                &[&format!("{}-{tag}",f.prefix)]).await.unwrap().get(0));
        }
        let gid = groups[0];
        db.execute("INSERT INTO public.user_allowed_groups(user_id,group_id) VALUES($1,$2)", &[&uid,&gid]).await.unwrap();
        db.execute(r#"UPDATE public.channel_monitor_v2_config SET enabled=false, group_ids=$1,
            platforms='[{"platform":"openai","enabled":true,"models":["demo"]}]',ignored_error_categories='{}' WHERE id=1"#,
            &[&groups]).await.unwrap();
        assert_eq!(get(&snapshot,&token).await.1["reason"], "CHANNEL_MONITOR_DISABLED");
        db.batch_execute("UPDATE public.channel_monitor_v2_config SET enabled=true WHERE id=1;
            UPDATE public.channel_monitor_v2_watermarks SET usage_coverage_start=now()-interval '1 day',
            error_coverage_start=now()-interval '1 day', data_through=now(),last_successful_at=now() WHERE id=1;").await.unwrap();
        db.execute("INSERT INTO public.channel_monitor_v2_metrics_rollup
            (bucket_start,bucket_seconds,platform,group_id,model,success_requests,error_requests,input_tokens,ttft_sum_ms,ttft_count)
            SELECT to_timestamp(floor(extract(epoch FROM now())/300)*300-300),300,'openai',g,'demo',
            CASE WHEN g=$1 THEN 3 ELSE 1000 END,1,50,360,3 FROM unnest($2::bigint[]) g", &[&gid,&groups]).await.unwrap();
        db.execute("INSERT INTO public.channel_monitor_v2_latency_histograms_rollup
            (bucket_start,bucket_seconds,platform,group_id,model,metric,upper_bound_ms,sample_count)
            SELECT bucket_start,300,platform,group_id,model,'ttft',150,3 FROM public.channel_monitor_v2_metrics_rollup WHERE group_id=$1", &[&gid]).await.unwrap();
        db.execute("INSERT INTO public.channel_monitor_v2_error_metrics_rollup
            (bucket_start,bucket_seconds,platform,group_id,model,error_category,taxonomy_version,error_requests)
            SELECT bucket_start,300,platform,group_id,model,'other',1,1 FROM public.channel_monitor_v2_metrics_rollup WHERE group_id=$1", &[&gid]).await.unwrap();
        let dims = ok(&format!("{V2}/dimensions?model=missing"),&token).await;
        assert_eq!(dims["groups"].as_array().unwrap().len(),1);
        assert_eq!(dims["groups"][0]["id"],gid);
        assert_eq!(dims["models"][0]["request_count"],0);
        assert_eq!(dims["models"][0]["platform"],"openai");
        let snap = ok(&snapshot,&token).await;
        assert!(snap["config"]["group_ids"].is_null());
        assert!(snap["config"]["platforms"][0]["models"].is_null());
        assert_eq!(snap["coverage"]["bucket_seconds"],300);
        assert_eq!(snap["trend"].as_array().unwrap().len(),1);
        let models = ok(&format!("{V2}/models?model=other&model=demo"),&token).await;
        let matrix = ok(&format!("{V2}/matrix?group_by=platform_group_model"),&token).await;
        assert_eq!(matrix["items"].as_array().unwrap().len(),1);
        assert_eq!(matrix["items"][0]["group_id"],gid);
        for row in [&snap,&snap["trend"][0],&matrix["items"][0],&matrix["items"][0]["buckets"][0],&models["items"][0]] {
            let m = &row["metrics"];
            assert_eq!(m["error_rate"].as_f64(),Some(0.25));
            assert_eq!(m["request_count"],0);
            assert_eq!(m["rpm"].as_f64(),Some(0.0));
            assert_eq!(m["ttft"]["p50_ms"],150);
            assert_eq!(m["ttft"]["sample_count"],0);
            assert!(m.get("upstream_attempt_count").is_none());
        }
        let empty = ok(&format!("{V2}/matrix?group_id={}",groups[1]),&token).await;
        assert_eq!(empty["items"],json!([]));
        let errors = ok(&format!("{V2}/errors"),&token).await;
        assert_eq!(errors["items"][0]["category"],"other");
        assert_eq!(errors["items"][0]["count"],0);
        assert!(errors["items"][0].get("details").is_none());
        let users = ok(&format!("{V2}/users"),&token).await;
        assert_eq!(users["items"][0]["user_id"],uid);
        assert_eq!(users["items"][0]["rank"],0);
        setting(db,"channel_monitor_hide_user_ranking","true").await;
        assert_eq!(ok(&format!("{V2}/users"),&token).await["items"],json!([]));
    }).catch_unwind().await;
    for table in [
        "metrics",
        "latency_histograms",
        "error_metrics",
        "user_metrics",
    ] {
        f.db.execute(
            &format!("DELETE FROM public.channel_monitor_v2_{table}_rollup WHERE group_id=ANY($1)"),
            &[&groups],
        )
        .await
        .unwrap();
    }
    f.db.execute(
        "DELETE FROM public.channel_monitors WHERE id=ANY($1)",
        &[&monitors],
    )
    .await
    .unwrap();
    f.db.batch_execute("BEGIN;
        DELETE FROM public.settings WHERE key IN ('channel_monitor_enabled','channel_monitor_mode',
        'channel_monitor_show_quota','channel_monitor_hide_throughput','channel_monitor_hide_user_ranking');
        INSERT INTO public.settings SELECT * FROM old_monitor_settings;
        UPDATE public.channel_monitor_v2_config c SET enabled=o.enabled,group_ids=o.group_ids,
        platforms=o.platforms,ignored_error_categories=o.ignored_error_categories FROM old_monitor_config o WHERE c.id=o.id;
        UPDATE public.channel_monitor_v2_watermarks w SET usage_coverage_start=o.usage_coverage_start,
        error_coverage_start=o.error_coverage_start,data_through=o.data_through,last_successful_at=o.last_successful_at
        FROM old_monitor_watermark o WHERE w.id=o.id; COMMIT;").await.unwrap();
    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn setting(db: &Client, key: &str, value: &str) {
    db.execute("INSERT INTO public.settings(key,value) VALUES ($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&key,&value]).await.unwrap();
}

async fn ok(path: &str, token: &str) -> Value {
    let (status, mut body) = get(path, token).await;
    assert_eq!(status, StatusCode::OK, "{path}");
    assert_eq!(body["code"], 0);
    body["data"].take()
}
