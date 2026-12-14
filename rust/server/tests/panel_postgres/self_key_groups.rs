//! Subscription entitlement for both API key writes, with disposable rows only.
use super::*;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::{panic::AssertUnwindSafe, time::Duration};

async fn with_groups(test: impl AsyncFnOnce(&mut Fixture, &[i64])) {
    let mut f = Fixture::new().await;
    let groups: Vec<i64> =
        f.db.query(
            "INSERT INTO public.groups(name,is_exclusive,subscription_type)
         VALUES ($1::text||'-a',true,'subscription'), ($1::text||'-b',false,'subscription')
         RETURNING id",
            &[&f.prefix],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let result = AssertUnwindSafe(test(&mut f, &groups)).catch_unwind().await;
    // The delete trigger emits an invalidation too. Remove all and only the
    // hashes for this fixture, even when the behavioral assertion failed.
    let hashes: Vec<String> =
        f.db.query(
            "DELETE FROM public.api_keys WHERE user_id=ANY($1)
         RETURNING encode(sha256(convert_to(key,'UTF8')),'hex')",
            &[&f.users],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    f.db.execute(
        "DELETE FROM public.auth_cache_invalidation_outbox WHERE cache_key::text=ANY($1)",
        &[&hashes],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.audit_logs WHERE actor_user_id=ANY($1)",
        &[&f.users],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.user_subscriptions WHERE user_id=ANY($1) AND group_id=ANY($2)",
        &[&f.users, &groups],
    )
    .await
    .unwrap();
    f.cleanup().await;
    f.db.execute("DELETE FROM public.groups WHERE id=ANY($1)", &[&groups])
        .await
        .unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

fn denied((status, body): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["reason"], "GROUP_NOT_ALLOWED");
    assert_eq!(body["message"], "user is not allowed to bind this group");
    assert!(body.get("data").is_none());
}

async fn counts(f: &Fixture, owner: i64) -> (i64, i64, i64) {
    let r = f.db.query_one(
        "SELECT (SELECT count(*) FROM public.api_keys WHERE user_id=$1),
                (SELECT count(*) FROM public.audit_logs WHERE actor_user_id=$1 AND action IN ('keys.create','keys.update')),
                (SELECT count(*) FROM public.auth_cache_invalidation_outbox o JOIN public.api_keys k
                  ON o.cache_key=encode(sha256(convert_to(k.key,'UTF8')),'hex') WHERE k.user_id=$1)", &[&owner],
    ).await.unwrap();
    (r.get(0), r.get(1), r.get(2))
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn live_subscriptions_authorize_both_writes_independently_of_standard_grants() {
    with_groups(async |f, groups| {
        let (owner, email, version) = f.user("user").await;
        let (other, other_email, other_version) = f.user("user").await;
        let token = signed_token(owner, &email, "user", version);
        let foreign = signed_token(other, &other_email, "user", other_version);
        f.db.execute("UPDATE public.users SET restrict_public_groups=true WHERE id=$1", &[&owner]).await.unwrap();
        // Go GetActiveByUserIDAndGroupID uses status and expiry, with no starts_at predicate.
        f.db.execute("INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at) VALUES
            ($1,$2,now(),now()+interval '2 days'), ($1,$3,now()+interval '1 day',now()+interval '2 days'),
            ($4,$3,now(),now()+interval '1 day')", &[&owner,&groups[0],&groups[1],&other]).await.unwrap();
        let (status,body) = post_key(&token,json!({"name":"paid","group_id":groups[0]})).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(body["data"]["group_id"],groups[0]);
        let key = body["data"]["id"].as_i64().unwrap();
        let private = put_key(key,&foreign,json!({"group_id":groups[1]})).await;
        assert_eq!(private.0,StatusCode::NOT_FOUND);
        assert_eq!(private.1["reason"],"API_KEY_NOT_FOUND");
        let (status,body) = put_key(key,&token,json!({"group_id":groups[1]})).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(body["data"]["group_id"],groups[1]);
        assert_eq!(counts(f,owner).await,(1,2,2));
        assert!(f.db.query_one("SELECT group_id=$2 AND user_id=$3 FROM public.api_keys WHERE id=$1", &[&key,&groups[1],&owner]).await.unwrap().get::<_,bool>(0));
    }).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn missing_expired_suspended_or_deleted_entitlements_never_mutate_keys() {
    with_groups(async |f,groups| {
        let (owner,email,version)=f.user("user").await;
        let (other,_,_)=f.user("user").await;
        let token=signed_token(owner,&email,"user",version);
        let group=groups[1];
        let key:i64=f.db.query_one("INSERT INTO public.api_keys(user_id,key,name) VALUES($1,$2,'original') RETURNING id", &[&owner,&f.prefix]).await.unwrap().get(0);
        f.db.execute("INSERT INTO public.user_allowed_groups(user_id,group_id) VALUES($1,$2)", &[&owner,&group]).await.unwrap();
        f.db.execute("INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at) VALUES
             ($1,$2,now(),now()+interval '1 day'),($3,$4,now(),now()+interval '1 day')", &[&other,&group,&owner,&groups[0]]).await.unwrap();
        for state in ["missing","expired","suspended","deleted"] {
            if state!="missing" {
                f.db.execute("INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at,status,deleted_at)
                    VALUES($1,$2,now()-interval '1 day',CASE WHEN $3::text='expired' THEN now() ELSE now()+interval '1 day' END,
                    CASE WHEN $3='suspended' THEN 'suspended' ELSE 'active' END, CASE WHEN $3='deleted' THEN now() END)", &[&owner,&group,&state]).await.unwrap();
            }
            let payload=json!({"name":"must not change","group_id":group,"user_id":other});
            let creation = post_key(&token, payload.clone()).await;
            let update = put_key(key, &token, payload).await;
            denied(creation);
            denied(update);
            f.db.execute("DELETE FROM public.user_subscriptions WHERE user_id=$1 AND group_id=$2", &[&owner,&group]).await.unwrap();
        }
        assert_eq!(counts(f,owner).await,(1,0,0));
        assert!(f.db.query_one("SELECT group_id IS NULL AND name='original' FROM public.api_keys WHERE id=$1", &[&key]).await.unwrap().get::<_,bool>(0));
    }).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn create_rechecks_entitlement_after_waiting_for_concurrent_revocation() {
    with_groups(async |f,groups| {
        let (owner,email,version)=f.user("user").await;
        let token=signed_token(owner,&email,"user",version);
        let group=groups[0];
        f.db.execute("INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at)
                   VALUES($1,$2,now(),now()+interval '1 day')", &[&owner,&group]).await.unwrap();
        let tx=f.db.transaction().await.unwrap();
        tx.execute("UPDATE public.user_subscriptions SET status='suspended' WHERE user_id=$1 AND group_id=$2", &[&owner,&group]).await.unwrap();
        let submit=post_key(&token,json!({"name":"blocked","group_id":group}));
        tokio::pin!(submit);
        {
            let wait_for_lock=async {
                loop {
                    let blocked:bool=tx.query_one("SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))", &[]).await.unwrap().get(0);
                    if blocked {break}
                    tokio::task::yield_now().await;
                }
            };
            tokio::select! {
                response=&mut submit=>panic!("write returned {} before subscription lock released",response.0),
                result=tokio::time::timeout(Duration::from_secs(3),wait_for_lock)=>result.expect("subscription lock wait"),
            }
        }
        tx.commit().await.unwrap();
        denied(submit.await);
        assert_eq!(counts(f,owner).await,(0,0,0));
    }).await;
}
