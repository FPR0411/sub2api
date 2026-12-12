//! Signup initializes a profile independently of the optional referral and bonus.
use super::signup_promos::{finish, promo};
use super::{
    Invitations, StatusCode, Value, application, json, panel_config, register, router_json_request,
};

const SWITCH: &str = "affiliate_enabled";

async fn inviter(f: &mut Invitations, count: i32) -> (i64, String) {
    let (id, _, _) = f.f.user("user").await;
    let code = format!("VIP-{id}_TEST");
    f.f.db.execute(
        "INSERT INTO public.user_affiliates(user_id,aff_code,aff_code_custom,aff_count,aff_rebate_rate_percent)
         VALUES ($1,$2,true,$3,12.5)",
         &[&id, &code, &count],
    ).await.unwrap();
    (id, code)
}

async fn signup(email: &str, invitation: &str, referral: &str, bonus: &str) -> (StatusCode, Value) {
    router_json_request(application(panel_config()).unwrap(),"POST","/api/v1/auth/register","",
        json!({"email":email, "password":"synthetic-referral-password", "invitation_code":invitation,
               "aff_code":format!("  {}\t",referral.to_ascii_lowercase()),"promo_code":bonus})).await
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn every_signup_gets_a_profile_even_when_no_referral_can_be_bound() {
    let mut f = Invitations::new().await;
    let (owner, code) = inviter(&mut f, 7).await;
    let emails = ["ordinary", "off", "absent", "invalid", "unknown"]
        .map(|tag| format!("{}-{tag}@example.invalid", f.f.prefix));
    f.set("invitation_code_enabled", "false").await;
    let ordinary = register(&application(panel_config()).unwrap(), &emails[0], "").await;
    let off = signup(&emails[1], "", &code, "").await;
    f.f.db
        .execute("DELETE FROM public.settings WHERE key=$1", &[&SWITCH])
        .await
        .unwrap();
    let absent = signup(&emails[2], "", &code, "").await;
    f.set(SWITCH, "true").await;
    // Even an exact database match must not bypass the service format check.
    let malformed = format!("{code}.");
    f.f.db
        .execute(
            "UPDATE public.user_affiliates SET aff_code=$2 WHERE user_id=$1",
            &[&owner, &malformed],
        )
        .await
        .unwrap();
    let invalid = signup(&emails[3], "", &malformed, "").await;
    let unknown = signup(&emails[4], "", &code, "").await;
    let rows = f.f.db.query(
        "SELECT a.aff_code, a.inviter_id IS NULL AND NOT a.aff_code_custom AND a.aff_rebate_rate_percent IS NULL
          AND a.aff_count=0 AND a.aff_quota=0 AND a.aff_frozen_quota=0 AND a.aff_history_quota=0
         FROM public.user_affiliates a JOIN public.users u ON u.id=a.user_id WHERE u.email=ANY($1)",
        &[&&emails[..]],
    ).await.unwrap();
    let count: i32 =
        f.f.db
            .query_one(
                "SELECT aff_count FROM public.user_affiliates WHERE user_id=$1",
                &[&owner],
            )
            .await
            .unwrap()
            .get(0);
    finish(f, &[], &emails).await;
    assert_eq!(ordinary.0, StatusCode::OK);
    assert_eq!(rows.len(), emails.len());
    for result in [off, absent, invalid, unknown] {
        assert_eq!(result.0, StatusCode::OK);
    }
    for row in rows {
        let generated: &str = row.get(0);
        assert_eq!(generated.len(), 12);
        assert!(
            generated
                .bytes()
                .all(|b| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&b))
        );
        assert!(row.get::<_, bool>(1));
    }
    assert_eq!(count, 7);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn two_applications_bind_one_custom_inviter_without_losing_increments() {
    let mut f = Invitations::new().await;
    let (owner, code) = inviter(&mut f, 5).await;
    f.set(SWITCH, "true").await;
    let emails = ["first", "second"].map(|tag| format!("{}-{tag}@example.invalid", f.f.prefix));
    let (left, right) = tokio::join!(
        signup(&emails[0], &f.codes[0], &code, ""),
        signup(&emails[1], &f.codes[4], &code, "")
    );
    let rows = f.f.db.query(
        "SELECT a.inviter_id, i.aff_count, i.aff_code=$2 AND i.aff_code_custom AND i.aff_rebate_rate_percent=12.5
           AND i.aff_quota=0 AND i.aff_history_quota=0 AND i.aff_frozen_quota=0
           AND NOT EXISTS (SELECT 1 FROM public.user_affiliate_ledger WHERE user_id=i.user_id)
         FROM public.users u JOIN public.user_affiliates a ON a.user_id=u.id
         JOIN public.user_affiliates i ON i.user_id=a.inviter_id WHERE u.email=ANY($1)",
        &[&&emails[..], &code],
    ).await.unwrap();
    finish(f, &[], &emails).await;
    assert_eq!(left.0, StatusCode::OK);
    assert_eq!(right.0, StatusCode::OK);
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.get::<_, i64>(0), owner);
        assert_eq!(row.get::<_, i32>(1), 7);
        assert!(row.get::<_, bool>(2));
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn existing_profile_and_first_inviter_survive_another_writer_during_signup() {
    let mut f = Invitations::new().await;
    let (first, _) = inviter(&mut f, 1).await;
    let (other, code) = inviter(&mut f, 0).await;
    f.set(SWITCH, "true").await;
    let email = format!("{}-raced@example.invalid", f.f.prefix);
    let group: i64 = f.f.db.query_one(
        "INSERT INTO public.groups(name,subscription_type) VALUES($1,'subscription') RETURNING id",
        &[&f.f.prefix],
    ).await.unwrap().get(0);
    f.set(
        "default_subscriptions",
        &json!([{"group_id":group,"validity_days":1}]).to_string(),
    )
    .await;
    // Pause the subscription FK check after user commit and before affiliate bootstrap.
    let tx = f.f.db.transaction().await.unwrap();
    tx.query_one(
        "SELECT id FROM public.groups WHERE id=$1 FOR UPDATE",
        &[&group],
    )
    .await
    .unwrap();
    let other_writer = async {
        let inserted = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let n = tx.execute(
                    "INSERT INTO public.user_affiliates(user_id, aff_code, aff_code_custom, inviter_id, aff_count)
                     SELECT id, 'FIRST-' || id, true, $2, 9 FROM public.users WHERE email=$1
                     ON CONFLICT DO NOTHING",
                     &[&email, &first],
                ).await.unwrap();
                if n == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }).await.is_ok();
        tx.commit().await.unwrap();
        inserted
    };
    let (result, inserted) = tokio::join!(signup(&email, &f.codes[0], &code, ""), other_writer);
    let rows = f.f.db.query(
        "SELECT a.inviter_id=$2 AND a.aff_code='FIRST-' || u.id AND a.aff_code_custom AND a.aff_count=9
           AND i.aff_count=0 FROM public.users u JOIN public.user_affiliates a ON a.user_id=u.id
         CROSS JOIN public.user_affiliates i WHERE u.email=$1 AND i.user_id=$3",
         &[&email, &first, &other],
     ).await.unwrap();
    f.f.db
        .execute("DELETE FROM public.groups WHERE id=$1", &[&group])
        .await
        .unwrap();
    finish(f, &[], &[email]).await;
    assert_eq!(result.0, StatusCode::OK);
    assert!(inserted);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get::<_, bool>(0));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn inviter_overflow_rolls_back_binding_only_and_allows_the_promo() {
    let mut f = Invitations::new().await;
    let (owner, code) = inviter(&mut f, i32::MAX).await;
    f.set(SWITCH, "true").await;
    let bonus = promo(&f, "affiliate", "0.75", 1, 0).await;
    let email = format!("{}-counter@example.invalid", f.f.prefix);
    let result = signup(&email, &f.codes[0], &code, &bonus).await;
    let rows = f.f.db.query(
        "SELECT a.inviter_id IS NULL AND i.aff_count=2147483647 AND r.used_by=u.id AND r.status='used'
            AND u.balance=3 AND u.total_recharged=0.75 AND p.used_count=1 AND x.bonus_amount=0.75
         FROM public.users u JOIN public.user_affiliates a ON u.id=a.user_id
         JOIN public.promo_code_usages x ON x.user_id=u.id JOIN public.promo_codes p ON p.id=x.promo_code_id
         CROSS JOIN public.redeem_codes r CROSS JOIN public.user_affiliates i
         WHERE u.email=$1 AND i.user_id=$2 AND r.code=$3 AND p.code=$4",
         &[&email, &owner, &f.codes[0], &bonus],
    ).await.unwrap();
    finish(f, &[&bonus], &[email]).await;
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(result.1["data"]["user"]["balance"], 3.0);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get::<_, bool>(0));
}
