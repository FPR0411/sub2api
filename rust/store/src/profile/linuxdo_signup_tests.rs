use super::*;
use crate::profile::LinuxDoFixtureChoice;
use crate::registration::staging_tests::{invitation, synthetic_invitation};
const HASH: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
async fn setup(tx: &Transaction<'_>) -> Session {
    setup_avatar(tx, "").await
}
async fn setup_avatar(tx: &Transaction<'_>, avatar: &str) -> Session {
    let session = Session::with_avatar(tx, avatar).await;
    tx.batch_execute("INSERT INTO public.settings(key,value) VALUES
      ('default_balance','1.25'),('default_concurrency','3'),
      ('invitation_code_enabled','true'),('backend_mode_enabled','false'),
      ('turnstile_enabled','false'),('tencent_captcha_enabled','false'),('aliyun_captcha_enabled','false'),
      ('auth_source_default_email_grant_on_signup','true'),('auth_source_default_email_balance','90'),
      ('auth_source_default_linuxdo_grant_on_signup','true'),
      ('auth_source_default_linuxdo_grant_on_first_bind','true'),
      ('auth_source_default_linuxdo_balance',' 7.75 '),('auth_source_default_linuxdo_concurrency',' 8 ')
      ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value").await.unwrap();
    session
}
async fn stage(
    locked: LockedCreation<'_, '_>,
    choice: LinuxDoFixtureChoice,
    code: &str,
    id: i64,
) -> Result<i64, ProfileError> {
    locked
        .stage_signup(
            HASH,
            Some(invitation(code, id)),
            None,
            choice,
            &Default::default(),
        )
        .await
        .map(|v| v.user_id)
}
async fn check_signup(grant: bool, name: bool) {
    let mut client = writer().await;
    let mut tx = client.transaction().await.unwrap();
    let session = setup(&tx).await;
    if !grant {
        tx.execute("UPDATE public.settings SET value='false' WHERE key='auth_source_default_linuxdo_grant_on_signup'",&[]).await.unwrap();
    }
    let (code, id) = synthetic_invitation(&tx).await;
    let unit = tx.transaction().await.unwrap();
    let request = session.request();
    let locked = request.lock(&unit, safe).await.unwrap();
    let user = stage(
        locked,
        LinuxDoFixtureChoice {
            adopt_name: name,
            adopt_avatar: false,
        },
        &code,
        id,
    )
    .await
    .unwrap();
    let row = unit.query_one(
        "SELECT u.signup_source,u.balance::float8,u.concurrency::int,u.username,
           i.user_id=u.id AND i.provider_subject=s.provider_subject AND i.provider_type='linuxdo'
             AND i.provider_key='linuxdo' AND i.metadata->>'subject'=s.provider_subject
             AND d.adopt_display_name=$4 AND NOT d.adopt_avatar
             AND (i.metadata->>'display_name') IS NOT DISTINCT FROM CASE WHEN $4 THEN 'Local'::text END,
           s.consumed_at IS NULL AND s.target_user_id IS NULL AND u.email=$5 AND r.used_by=u.id
             AND r.status='used' AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants g WHERE g.user_id=u.id)
         FROM public.users u JOIN public.pending_auth_sessions s ON s.id=$2
         JOIN public.redeem_codes r ON r.id=$3
         LEFT JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
         LEFT JOIN public.auth_identities i ON i.id=d.identity_id WHERE u.id=$1",
        &[&user,&session.receipt.session,&id,&name,&ADDRESS],
    ).await.unwrap();
    unit.rollback().await.unwrap();
    let clean = restored(&tx, id, session.receipt.session).await;
    tx.rollback().await.unwrap();
    assert!(clean);
    assert_eq!(row.get::<_, String>(0), "linuxdo");
    assert_eq!(
        (row.get::<_, f64>(1), row.get::<_, i32>(2)),
        if grant { (7.75, 8) } else { (1.25, 3) }
    );
    assert_eq!(row.get::<_, String>(3), if name { "Local" } else { "" });
    assert_eq!(
        row.get::<_, Option<bool>>(4),
        Some(true),
        "missing identity or adoption decision"
    );
    assert!(row.get::<_, bool>(5));
}
async fn restored(tx: &Transaction<'_>, id: i64, session: i64) -> bool {
    tx.query_one("SELECT status='unused' AND used_by IS NULL AND used_at IS NULL
      AND NOT EXISTS(SELECT 1 FROM public.users WHERE email=$1)
      AND NOT EXISTS(SELECT 1 FROM public.identity_adoption_decisions WHERE pending_auth_session_id=$2)
      AND EXISTS(SELECT 1 FROM public.pending_auth_sessions s WHERE s.id=$2 AND s.consumed_at IS NULL
        AND NOT EXISTS(SELECT 1 FROM public.auth_identities i WHERE i.provider_type=s.provider_type
          AND i.provider_key=s.provider_key AND i.provider_subject=s.provider_subject))
      FROM public.redeem_codes WHERE id=$3",&[&ADDRESS,&session,&id]).await.unwrap().get(0)
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn enabled_signup_uses_linuxdo_defaults_once_and_adopts_name() {
    check_signup(true, true).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_signup_uses_global_not_email_or_first_bind_grant() {
    check_signup(false, false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn provider_claim_after_session_lock_never_transfers_the_identity() {
    let mut client = writer().await;
    let mut tx = client.transaction().await.unwrap();
    let session = setup(&tx).await;
    let (code, id) = synthetic_invitation(&tx).await;
    let owner: i64 = tx
        .query_one(
            "INSERT INTO public.users(email,password_hash)
         VALUES('rust-other-guard@example.invalid',$1) RETURNING id",
            &[&HASH],
        )
        .await
        .unwrap()
        .get(0);
    let unit = tx.transaction().await.unwrap();
    let request = session.request();
    let locked = request.lock(&unit, safe).await.unwrap();
    let identity: i64 = unit.query_one(
        "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
         SELECT $1,provider_type,provider_key,provider_subject
         FROM public.pending_auth_sessions WHERE id=$2 RETURNING id",
        &[&owner,&session.receipt.session],
    ).await.unwrap().get(0);
    let result = stage(locked, Default::default(), &code, id).await;
    let unchanged: bool = unit.query_one(
        "SELECT user_id=$1 AND NOT(metadata ? 'subject') FROM public.auth_identities WHERE id=$2",
        &[&owner,&identity],
    ).await.unwrap().get(0);
    unit.rollback().await.unwrap();
    let clean = restored(&tx, id, session.receipt.session).await;
    tx.rollback().await.unwrap();
    assert!(unchanged && clean);
    assert!(
        matches!(result, Err(ProfileError::IdentityConflict)),
        "foreign identity not rejected"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn late_decision_conflict_reverts_identity_user_and_claim() {
    let mut client = writer().await;
    let mut tx = client.transaction().await.unwrap();
    let session = setup(&tx).await;
    let (code, id) = synthetic_invitation(&tx).await;
    let unit = tx.transaction().await.unwrap();
    let request = session.request();
    let locked = request.lock(&unit, safe).await.unwrap();
    unit.execute(
        "INSERT INTO public.identity_adoption_decisions
         (pending_auth_session_id,adopt_display_name,adopt_avatar) VALUES ($1,false,false)",
        &[&session.receipt.session],
    )
    .await
    .unwrap();
    let result = stage(locked, Default::default(), &code, id).await;
    let staged: bool = unit
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM public.auth_identities i
         JOIN public.users u ON u.id=i.user_id JOIN public.redeem_codes r ON r.used_by=u.id
         WHERE r.id=$1 AND u.email=$2)",
            &[&id, &ADDRESS],
        )
        .await
        .unwrap()
        .get(0);
    unit.rollback().await.unwrap();
    let clean = restored(&tx, id, session.receipt.session).await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(result, Err(ProfileError::IdentityConflict)),
        "existing decision not rejected"
    );
    assert!(staged && clean);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn signup_cannot_skip_required_invitation() {
    let mut client = writer().await;
    let tx = client.transaction().await.unwrap();
    let session = setup(&tx).await;
    let request = session.request();
    let locked = request.lock(&tx, safe).await.unwrap();
    let result = locked
        .stage_signup(HASH, None, None, Default::default(), &Default::default())
        .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(
            result,
            Err(ProfileError::Registration(
                crate::registration::RegistrationError::InvalidInvitation
            ))
        ),
        "missing invitation accepted"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_policy_after_guard_is_not_permission_to_create() {
    let mut client = writer().await;
    let mut tx = client.transaction().await.unwrap();
    let session = setup(&tx).await;
    let (code, id) = synthetic_invitation(&tx).await;
    for (key, value) in [
        ("backend_mode_enabled", "true"),
        ("turnstile_enabled", "true"),
        ("tencent_captcha_enabled", "true"),
        ("aliyun_captcha_enabled", "true"),
        ("registration_enabled", "false"),
        ("email_verify_enabled", "false"),
        ("force_email_on_third_party_signup", "true"),
        ("invitation_code_enabled", "false"),
    ] {
        let unit = tx.transaction().await.unwrap();
        let request = session.request();
        let locked = request.lock(&unit, safe).await.unwrap();
        assert_eq!(
            unit.execute(
                "UPDATE public.settings SET value=$2 WHERE key=$1",
                &[&key, &value]
            )
            .await
            .unwrap(),
            1
        );
        let result = stage(locked, Default::default(), &code, id).await;
        let clean = restored(&unit, id, session.receipt.session).await;
        unit.rollback().await.unwrap();
        assert!(result.is_err() && clean, "stale policy accepted: {key}");
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn avatar_only_signup_inherits_global_amounts_without_recording_a_login() {
    let mut client = writer().await;
    let tx = client.transaction().await.unwrap();
    let url = "https://linux.do/user_avatar/linux.do/guard/24/01.png";
    let session = setup_avatar(&tx, url).await;
    tx.batch_execute(
        "UPDATE public.settings SET value='-1' WHERE key='auth_source_default_linuxdo_balance';
        UPDATE public.settings SET value='0' WHERE key='auth_source_default_linuxdo_concurrency';
        UPDATE public.settings SET value='false' WHERE key='invitation_code_enabled'",
    )
    .await
    .unwrap();
    let request = session.request();
    let locked = request
        .lock(&tx, |r, n, a| r == "/usage" && n == "Local" && a == url)
        .await
        .unwrap();
    let choice = LinuxDoFixtureChoice {
        adopt_name: false,
        adopt_avatar: true,
    };
    let user = locked
        .stage_signup(HASH, None, None, choice, &Default::default())
        .await
        .unwrap()
        .user_id;
    let row = tx
        .query_one(
            "SELECT u.balance=1.25 AND u.concurrency=3 AND u.username='' AND a.url=$2
            AND i.metadata->>'avatar_url'=$2 AND d.adopt_avatar AND NOT d.adopt_display_name,
            u.last_login_at IS NULL AND u.last_active_at IS NULL
         FROM public.users u JOIN public.user_avatars a ON a.user_id=u.id
         JOIN public.auth_identities i ON i.user_id=u.id
         JOIN public.identity_adoption_decisions d ON d.identity_id=i.id WHERE u.id=$1",
            &[&user, &url],
        )
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(
        row.get::<_, bool>(0),
        "unexpected avatar or signup defaults"
    );
    assert!(
        row.get::<_, bool>(1),
        "signup recorded a login before completion"
    );
}
