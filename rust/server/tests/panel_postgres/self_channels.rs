//! Opt-in tests; like other panel settings tests, run with --test-threads=1.
use super::*;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;

const CHANNELS: &str = "/api/v1/channels/available";
const PLAZA: &str = "/api/v1/model-plaza";
const KEYS: &[&str] = &[
    "available_channels_enabled",
    "model_plaza_enabled",
    "model_plaza_require_auth",
    "model_plaza_description",
    "backend_mode_enabled",
    "panel_rate_limit_settings",
];

async fn set(f: &Fixture, key: &str, value: &str) {
    assert!(KEYS.contains(&key));
    f.db.execute("INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()", &[&key,&value]).await.unwrap();
}

async fn call(router: &axum::Router, path: &str, header: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .uri(path)
        .header("accept-language", "zh-CN");
    if let Some(auth) = header {
        req = req.header("authorization", auth);
    }
    let mut req = req.body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 5], 40000))));
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    if path == PLAZA && status == StatusCode::OK {
        assert!(response.headers().get_all("vary").iter().any(|h| {
            h.to_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("accept-language")
        }));
    }
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL; serialize shared settings tests"]
async fn channels_and_plaza_keep_auth_visibility_and_public_price_contracts() {
    let mut f = Fixture::new().await;
    let before =
        f.db.query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&KEYS],
        )
        .await
        .unwrap();
    let mut groups = Vec::<i64>::new();
    let mut channels = Vec::<i64>::new();
    let result = AssertUnwindSafe(async {
        let (id, email, version) = f.user("user").await;
        let token = signed_token(id, &email, "user", version);
        let auth = format!("Bearer {token}");
        let router = application(panel_config()).unwrap();
        for key in KEYS { set(&f,key,"false").await; }
        set(&f,"panel_rate_limit_settings",r#"{"enabled":false}"#).await;
        let (status,body) = call(&router,CHANNELS,Some(&auth)).await;
        assert_eq!(status,StatusCode::OK,"disabled authenticated channel list");
        assert_eq!(body["data"],json!([]));
        assert_eq!(call(&router,CHANNELS,None).await.0,StatusCode::UNAUTHORIZED);
        let (status, body) = call(&router,PLAZA,None).await;
        assert_eq!(status,StatusCode::NOT_FOUND);
        assert_eq!(body["message"],"Model plaza is not enabled");
        set(&f,"available_channels_enabled","true").await;
        set(&f,"model_plaza_enabled","true").await;
        set(&f,"model_plaza_description","Synthetic plaza").await;
        set(&f,"model_plaza_require_auth","true").await;
        let (status, body) = call(&router,PLAZA,None).await;
        assert_eq!(status,StatusCode::UNAUTHORIZED);
        assert_eq!(body["message"],"Authentication required");
        set(&f,"model_plaza_require_auth","false").await;
        assert_eq!(call(&router,PLAZA,Some("Bearer invalid")).await.0,StatusCode::UNAUTHORIZED);
        let stale = format!("Bearer {}",signed_token(id,&email,"user",version ^ 1));
        let (status,reason) = call(&router,PLAZA,Some(&stale)).await;
        assert_eq!(status,StatusCode::UNAUTHORIZED);
        assert_eq!(reason["code"],"TOKEN_REVOKED");
        set(&f,"backend_mode_enabled","true").await;
        for header in [None, Some(auth.as_str())] {
            assert_eq!(call(&router,PLAZA,header).await.0,StatusCode::FORBIDDEN);
        }
        set(&f,"backend_mode_enabled","false").await;
        let channel_name = format!("{}-Z", f.prefix);
        for name in [&channel_name, &format!("{}-a", f.prefix)] {
            let row = f.db.query_one(r#"INSERT INTO public.channels(name,model_mapping,features_config)
                VALUES($1,'{"openai":{"Alias":"priced","Free":"hidden-target","p*":"*"},"anthropic":{"Other":"hidden-target"}}','{"internal":"never-show"}') RETURNING id"#,&[name]).await.unwrap();
            channels.push(row.get(0));
        }
        for (i,platform,exclusive,kind) in [
            (0,"openai",false,"standard"), (1,"openai",false,"subscription"),
            (2,"anthropic",true,"standard"), (3,"composite",true,"subscription"),
            (4,"openai",true,"standard"), (5,"openai",false,"standard"),
        ] {
            let row = f.db.query_one(r#"INSERT INTO public.groups(name,platform,is_exclusive,subscription_type,rate_multiplier,i18n)
               VALUES($1,$2,$3,$4,10-$5::int,'{"zh":{"name":"本地用户组","description":"本地描述"}}') RETURNING id"#,
               &[&format!("{}-g{i}",f.prefix),&platform,&exclusive,&kind,&i]).await.unwrap();
            let gid:i64 = row.get(0);
            groups.push(gid);
            f.db.execute("INSERT INTO public.channel_groups(channel_id,group_id) VALUES($1,$2)",&[&channels[usize::from(i==5)],&gid]).await.unwrap();
        }
        f.db.execute("INSERT INTO public.user_allowed_groups(user_id,group_id) VALUES($1,$2)",&[&id,&groups[2]]).await.unwrap();
        f.db.execute("INSERT INTO public.user_group_rate_multipliers(user_id,group_id,rate_multiplier) VALUES($1,$2,0.25)",&[&id,&groups[2]]).await.unwrap();
        f.db.execute("INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at) VALUES($1,$2,now(),now()+interval '1 day'),($1,$3,now()-interval '3 days',now()-interval '1 day')",&[&id,&groups[3],&groups[4]]).await.unwrap();
        f.db.execute(r#"INSERT INTO public.channel_model_pricing(channel_id,platform,models,billing_mode,input_price) VALUES($1,'openai','["Priced","priced","Only","omit-*"]','token',0.125)"#,&[&channels[0]]).await.unwrap();
        let (status,body) = call(&router,CHANNELS,Some(&auth)).await;
        assert_eq!(status,StatusCode::OK);
        let visible:Vec<_> = body["data"].as_array().unwrap().iter().filter(|ch| ch["name"].as_str().unwrap().starts_with(&f.prefix)).collect();
        assert_eq!(visible.len(),2);
        let channel = visible[1];
        assert_eq!(channel["name"],channel_name);
        assert_eq!(channel.as_object().unwrap().len(),3);
        assert_eq!(visible[0]["platforms"].as_array().unwrap().len(),1);
        assert_eq!(visible[0]["platforms"][0]["platform"],"openai");
        let sections = &channel["platforms"];
        assert_eq!(sections[0]["platform"],"anthropic");
        assert_eq!(sections[1]["platform"],"openai");
        assert_eq!(sections[1]["groups"].as_array().unwrap().len(),2);
        assert_eq!(sections[1]["groups"][0]["id"],groups[0]);
        assert_eq!(sections[1]["groups"][1]["id"],groups[3]);
        assert_eq!(sections[1]["groups"][0]["name"],"本地用户组");
        let models = sections[1]["supported_models"].as_array().unwrap();
        assert_eq!(models.iter().map(|m| m["name"].as_str().unwrap()).collect::<Vec<_>>(),["Alias","Free","Only","Priced"]);
        assert_eq!(models[0]["pricing"]["input_price"],0.125);
        assert_eq!(models[0]["pricing"]["intervals"],json!([]));
        assert!(models[1]["pricing"].is_null());
        for forbidden in ["hidden-target","never-show","billing_model_source","restrict_models","channel_id","i18n","user_rate_multiplier","sort_order","fast_multiplier"] {
            assert!(!channel.to_string().contains(forbidden));
        }
        for (header, expected) in [(None,vec![5,1,0]),(Some(auth.as_str()),vec![5,3,2,1,0])] {
            let (status,body) = call(&router,PLAZA,header).await;
            assert_eq!(status,StatusCode::OK);
            assert_eq!(body["data"]["description"],"Synthetic plaza");
            let mine:Vec<_> = body["data"]["groups"].as_array().unwrap().iter().filter(|g| groups.contains(&g["id"].as_i64().unwrap())).collect();
            assert_eq!(mine.iter().map(|g|g["id"].as_i64().unwrap()).collect::<Vec<_>>(),expected.into_iter().map(|i:usize|groups[i]).collect::<Vec<_>>());
            assert_eq!(mine[0]["description"],"本地描述");
            assert_eq!(mine[0]["models"].as_array().unwrap().len(),2);
            assert!(mine[0]["models"][0].get("official_pricing").is_some());
            assert!(!body["data"].to_string().contains("hidden-target"));
            if header.is_some() {
                assert_eq!(mine[2]["user_rate_multiplier"],0.25);
                assert_eq!(mine[1]["models"].as_array().unwrap().len(),5);
            }
        }
        f.db.execute("UPDATE public.users SET restrict_public_groups=true WHERE id=$1",&[&id]).await.unwrap();
        let (status,body) = call(&router,PLAZA,Some(&auth)).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(body["data"]["groups"].as_array().unwrap().len(),2);
        set(&f,"panel_rate_limit_settings",r#"{"enabled":true,"public_ip_rpm":1}"#).await;
        let limited = application(panel_config()).unwrap();
        assert_eq!(call(&limited,PLAZA,None).await.0,StatusCode::OK);
        assert_eq!(call(&limited,PLAZA,Some(&auth)).await.0,StatusCode::TOO_MANY_REQUESTS);
    }).catch_unwind().await;
    let mut cleanup = vec![
        f.db.execute("DELETE FROM public.settings WHERE key=ANY($1)", &[&KEYS])
            .await,
    ];
    for row in before {
        let key: String = row.get(0);
        let value: Option<String> = row.get(1);
        let at: SystemTime = row.get(2);
        cleanup.push(
            f.db.execute(
                "INSERT INTO public.settings(key,value,updated_at) VALUES($1,$2,$3)",
                &[&key, &value, &at],
            )
            .await,
        );
    }
    for table in [
        "user_subscriptions",
        "user_group_rate_multipliers",
        "user_allowed_groups",
    ] {
        cleanup.push(
            f.db.execute(
                &format!("DELETE FROM public.{table} WHERE user_id=ANY($1)"),
                &[&f.users],
            )
            .await,
        );
    }
    cleanup.push(
        f.db.execute("DELETE FROM public.channels WHERE id=ANY($1)", &[&channels])
            .await,
    );
    cleanup.push(
        f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
            .await,
    );
    f.cleanup().await;
    for item in cleanup {
        item.unwrap();
    }
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
