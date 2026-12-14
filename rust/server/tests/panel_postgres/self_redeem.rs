//! POST only. Run assertions in a task so a RED still cleans up the fixture.
use super::*;
use serde_json::json;

const PATH: &str = "/api/v1/redeem";

// Like the registration fixture, this changes global settings in the opt-in DB.
// Run with --test-threads=1. The temp snapshot lives only on the fixture client.
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL; run serially"]
async fn redeem_affiliate_freezes_capped_rebates_once_and_respects_the_inviter_rate() {
    let mut f = Fixture::new().await;
    let (inviter, _, _) = f.user("user").await;
    let (child, email, version) = f.user("user").await;
    let token = signed_token(child, &email, "user", version);
    let codes = vec![format!("r{child}-aff1"), format!("r{child}-aff2")];
    let keys = vec![
        "affiliate_enabled",
        "affiliate_rebate_rate",
        "affiliate_rebate_duration_days",
        "affiliate_rebate_freeze_hours",
        "affiliate_rebate_per_invitee_cap",
    ];
    let values = vec!["true", "12.5", "0", "48", "1.75"];
    let setup = async {
        let tx = f.db.transaction().await?;
        tx.execute(
            "INSERT INTO public.user_affiliates(user_id,aff_code,inviter_id,aff_count)
             VALUES ($1,$3,NULL,1),($2,$4,$1,0)",
            &[
                &inviter,
                &child,
                &format!("I{inviter}"),
                &format!("C{child}"),
            ],
        )
        .await?;
        tx.execute(
            "INSERT INTO public.redeem_codes(code,type,value,status)
             VALUES ($1,'balance',8,'unused'),($2,'balance',4,'unused')",
            &[&codes[0], &codes[1]],
        )
        .await?;
        tx.execute(
            "CREATE TEMP TABLE redeem_before AS SELECT key,value,updated_at
             FROM public.settings WHERE key=ANY($1::text[])",
            &[&keys],
        )
        .await?;
        tx.execute(
            "INSERT INTO public.settings(key,value)
             SELECT * FROM unnest($1::text[], $2::text[])
             ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=now()",
            &[&keys, &values],
        )
        .await?;
        tx.commit().await
    }
    .await;
    if let Err(err) = setup {
        cleanup(&mut f).await;
        panic!("affiliate fixture setup failed: {err}");
    }

    // Keep the fixture connection outside the task; even a handler panic must
    // not leak the global switch. Read the ledger *before* the second credit:
    // the cap could otherwise mask an extra payout for the replay.
    let first_code = codes[0].clone();
    let first_token = token.clone();
    let first = tokio::spawn(async move {
        let body = json!({"code":first_code});
        let granted = post_json(PATH, &first_token, body.clone()).await;
        let replay = post_json(PATH, &first_token, body).await;
        assert_eq!(granted.0, StatusCode::OK);
        assert_eq!(replay.0, StatusCode::CONFLICT);
        assert_eq!(replay.1["reason"], "REDEEM_CODE_USED");
    })
    .await;
    let ledger = "SELECT count(*)=$3 AND sum(amount)=$4::text::numeric
                  AND bool_and(action='accrue' AND source_order_id IS NULL
                     AND frozen_until IS NOT NULL
                     AND frozen_until-created_at=interval '48 hours')
                  FROM public.user_affiliate_ledger WHERE user_id=$1 AND source_user_id=$2";
    let after_replay =
        f.db.query_one(ledger, &[&inviter, &child, &1i64, &"1"])
            .await;
    // 8 * 12.5% = 1.00. The override would pay 4 * 25% = 1.00, but only
    // 0.75 remains under the per-invitee cap (the global rate would pay 0.50).
    let overridden =
        f.db.execute(
            "UPDATE public.user_affiliates SET aff_rebate_rate_percent=25 WHERE user_id=$1",
            &[&inviter],
        )
        .await;
    let second_code = codes[1].clone();
    let second = tokio::spawn(async move {
        let response = post_json(PATH, &token, json!({"code":second_code})).await;
        assert_eq!(response.0, StatusCode::OK);
    })
    .await;
    let capped =
        f.db.query_one(ledger, &[&inviter, &child, &2i64, &"1.75"])
            .await;
    let quotas =
        f.db.query_one(
            "SELECT a.aff_quota=0 AND a.aff_frozen_quota=1.75 AND a.aff_history_quota=1.75
         AND c.aff_quota=0 AND c.aff_frozen_quota=0 AND c.aff_history_quota=0
         AND u.balance=24.5 AND u.total_recharged=15.25
         FROM public.user_affiliates a CROSS JOIN public.user_affiliates c
         JOIN public.users u ON u.id=c.user_id WHERE a.user_id=$1 AND c.user_id=$2",
            &[&inviter, &child],
        )
        .await;

    // Restore original rows in place, including their original timestamps;
    // remove only keys absent before this test. No assertions before cleanup.
    let tx = f.db.transaction().await.unwrap();
    tx.execute(
        "DELETE FROM public.settings WHERE key=ANY($1::text[])
         AND NOT EXISTS (SELECT 1 FROM pg_temp.redeem_before b WHERE b.key=settings.key)",
        &[&keys],
    )
    .await
    .unwrap();
    tx.execute(
        "UPDATE public.settings s SET value=b.value,updated_at=b.updated_at
         FROM pg_temp.redeem_before b WHERE s.key=b.key",
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let removed =
        f.db.execute(
            "DELETE FROM public.user_affiliate_ledger WHERE user_id=$1 AND source_user_id=$2",
            &[&inviter, &child],
        )
        .await;
    let profiles =
        f.db.execute(
            "DELETE FROM public.user_affiliates WHERE user_id IN ($1,$2)",
            &[&inviter, &child],
        )
        .await;
    let cleared =
        f.db.execute(
            "DELETE FROM public.redeem_codes WHERE code=ANY($1::text[])",
            &[&codes],
        )
        .await;
    cleanup(&mut f).await;
    first.unwrap();
    second.unwrap();
    assert_eq!(overridden.unwrap(), 1);
    assert!(after_replay.unwrap().get::<_, bool>(0));
    assert!(capped.unwrap().get::<_, bool>(0));
    assert!(quotas.unwrap().get::<_, bool>(0));
    assert_eq!(removed.unwrap(), 2);
    assert_eq!(profiles.unwrap(), 2);
    assert_eq!(cleared.unwrap(), 2);
}

async fn cleanup(f: &mut Fixture) {
    let removed =
        f.db.execute(
            "DELETE FROM public.idempotency_records WHERE scope='panel.redeem.failures.v1'
         AND idempotency_key_hash IN (
             SELECT encode(sha256(convert_to(uid::text,'UTF8')),'hex') FROM unnest($1::bigint[]) uid
         )",
            &[&f.users],
        )
        .await;
    f.cleanup().await;
    removed.unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn redeem_subscription_rollback_extension_and_reduction_are_owner_scoped() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let (other, second, v2) = f.user("user").await;
    let token = signed_token(id, &email, "user", version);
    let foreign = signed_token(other, &second, "user", v2);
    let group: i64 = f.db.query_one(
        "INSERT INTO public.groups(name,subscription_type) VALUES($1,'subscription') RETURNING id",
        &[&f.prefix],
    ).await.unwrap().get(0);
    let mut codes = Vec::new();
    for days in [0i32, 5, -3] {
        let code = format!("r{id}-s{days}");
        f.db.execute(
            "INSERT INTO public.redeem_codes(code,type,value,status,group_id,validity_days)
            VALUES($1,'subscription',0,'unused',$2,$3)",
            &[&code, &group, &days],
        )
        .await
        .unwrap();
        codes.push(code);
    }
    let input = codes.clone();
    let check = tokio::spawn(async move {
        let first = post_json(PATH, &token, json!({"code":input[0]})).await;
        assert_eq!(first.0, StatusCode::OK);
        assert_eq!(first.1["data"]["group_id"], group);
        let denied = post_json(PATH, &foreign, json!({"code":input[2]})).await;
        assert_eq!(denied.0, StatusCode::NOT_FOUND);
        assert_eq!(denied.1["reason"], "SUBSCRIPTION_NOT_FOUND");
        let (plus, minus) = tokio::join!(
            post_json(PATH, &token, json!({"code":input[1]})),
            post_json(PATH, &token, json!({"code":input[2]}))
        );
        assert_eq!(plus.0, StatusCode::OK);
        assert_eq!(minus.0, StatusCode::OK);
    })
    .await;
    let term =
        f.db.query_one(
            "SELECT user_id=$1 AND status='active' AND
        expires_at=starts_at+interval '32 days' FROM public.user_subscriptions
        WHERE group_id=$2 AND deleted_at IS NULL",
            &[&id, &group],
        )
        .await;
    f.db.execute(
        "DELETE FROM public.redeem_codes WHERE code=ANY($1::text[])",
        &[&codes],
    )
    .await
    .unwrap();
    f.db.execute(
        "DELETE FROM public.user_subscriptions WHERE group_id=$1",
        &[&group],
    )
    .await
    .unwrap();
    f.db.execute("DELETE FROM public.groups WHERE id=$1", &[&group])
        .await
        .unwrap();
    cleanup(&mut f).await;
    check.unwrap();
    assert!(term.unwrap().get::<_, bool>(0));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn redeem_credits_only_the_subject_once_and_rejects_unusable_codes() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let (other, second, v2) = f.user("user").await;
    let token = signed_token(id, &email, "user", version);
    let foreign = signed_token(other, &second, "user", v2);
    let mut codes = Vec::new();
    for (suffix, kind, amount) in [
        ("a", "balance", "2.75"),
        ("b", "concurrency", "-12"),
        ("c", "invitation", "0"),
        ("d", "balance", "1"),
        ("e", "subscription", "1"),
        ("f", "concurrency", "3.9"),
        ("g", "balance", "-100"),
    ] {
        let code = format!("r{id}-{suffix}");
        f.db.execute(
            "INSERT INTO public.redeem_codes(code,type,value,status,notes,expires_at)
             VALUES($1,$2,$3::text::numeric,'unused','private',
                 CASE WHEN $4 THEN now()-interval '1 minute' END)",
            &[&code, &kind, &amount, &(suffix == "d")],
        )
        .await
        .unwrap();
        codes.push(code);
    }
    let input = codes.clone();
    let check = tokio::spawn(async move {
        let router = application(panel_config()).unwrap();
        let post = |index: usize| {
            router_json_request(
                router.clone(),
                "POST",
                PATH,
                &token,
                json!({"code":input[index],"user_id":other,"value":1000}),
            )
        };
        assert_eq!(
            post_json(PATH, "", json!({"code":input[0]})).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            post_json(PATH, &token, json!({"code":""})).await.0,
            StatusCode::BAD_REQUEST
        );
        let (a, b) = tokio::join!(post(0), post(0));
        let (won, lost) = if a.0 == StatusCode::OK {
            (a, b)
        } else {
            (b, a)
        };
        assert_eq!(won.0, StatusCode::OK);
        let data = &won.1["data"];
        assert_eq!(data["code"], input[0]);
        assert_eq!(data["type"], "balance");
        assert_eq!(data["status"], "used");
        assert_eq!(data["value"], 2.75);
        assert_eq!(data["used_by"], id);
        assert!(data["used_at"].is_string());
        assert!(data.get("notes").is_none());
        assert_eq!(lost.0, StatusCode::CONFLICT);
        let (status, replay) = post_json(PATH, &foreign, json!({"code":input[0]})).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(replay["reason"], "REDEEM_CODE_USED");
        assert!(replay.get("data").is_none());
        for (i, status, reason) in [
            (2, StatusCode::BAD_REQUEST, "REDEEM_CODE_UNSUPPORTED_TYPE"),
            (3, StatusCode::CONFLICT, "REDEEM_CODE_EXPIRED"),
            (4, StatusCode::BAD_REQUEST, "REDEEM_CODE_INVALID"),
        ] {
            let (actual, body) = post(i).await;
            assert_eq!(actual, status);
            assert_eq!(body["reason"], reason);
        }
        assert_eq!(post(1).await.0, StatusCode::OK);
        assert_eq!(post(5).await.0, StatusCode::OK);
        assert_eq!(
            post_json(PATH, &foreign, json!({"code":input[6]})).await.0,
            StatusCode::OK
        );
    })
    .await;
    let balances =
        f.db.query_one(
            "SELECT a.balance=15.25 AND a.total_recharged=6 AND a.concurrency=3
          AND b.balance=0 AND b.total_recharged=3.25 AND b.concurrency=4
          FROM public.users a CROSS JOIN public.users b WHERE a.id=$1 AND b.id=$2",
            &[&id, &other],
        )
        .await;
    let unchanged =
        f.db.execute(
            "DELETE FROM public.redeem_codes WHERE code=ANY($1::text[])
         AND status='unused' AND used_by IS NULL AND used_at IS NULL",
            &[&&codes[2..5]],
        )
        .await;
    f.db.execute(
        "DELETE FROM public.redeem_codes WHERE code=ANY($1::text[])",
        &[&codes],
    )
    .await
    .unwrap();
    cleanup(&mut f).await;
    check.unwrap();
    assert!(balances.unwrap().get::<_, bool>(0));
    assert_eq!(unchanged.unwrap(), 3);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn redeem_limits_failures_per_user_even_when_the_next_code_is_valid() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let (second, address, v2) = f.user("user").await;
    let code = format!("r{id}-valid");
    f.db.execute(
        "INSERT INTO public.redeem_codes(code,type,value,status) VALUES($1,'balance',1,'unused')",
        &[&code],
    )
    .await
    .unwrap();
    let valid = code.clone();
    let check = tokio::spawn(async move {
        let token = signed_token(id, &email, "user", version);
        let other = signed_token(second, &address, "user", v2);
        let router = application(panel_config()).unwrap();
        for i in 0..30 {
            let (status, body) = router_json_request(
                router.clone(),
                "POST",
                PATH,
                &token,
                json!({"code":format!("r{id}-bad{i}")}),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(body["reason"], "REDEEM_CODE_NOT_FOUND");
        }
        let (status, body) =
            router_json_request(router.clone(), "POST", PATH, &token, json!({"code":valid})).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["reason"], "REDEEM_RATE_LIMITED");
        let (status, body) =
            router_json_request(router, "POST", PATH, &other, json!({"code":valid})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["used_by"], second);
    })
    .await;
    f.db.execute("DELETE FROM public.redeem_codes WHERE code=$1", &[&code])
        .await
        .unwrap();
    cleanup(&mut f).await;
    check.unwrap();
}
