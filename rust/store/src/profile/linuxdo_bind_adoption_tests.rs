//! Stage with a real unlinked choice, inspect inside the transaction, then
//! roll back before re-reading. Nothing here authenticates a browser.
use super::super::super::super::bind_login::{Staged, stage};
use super::super::PreparedSession;
use super::*;
use crate::profile::{LinuxDoFixtureChoice as Choice, LinuxDoFixtureIntent, PendingLinuxDoFixture};
const AVATAR: &str = "https://linux.do/user_avatar/linux.do/guard/24/01.png";

async fn setup(tx: &Transaction<'_>, targeted: bool) -> (Session, Identity) {
    let (s, u) = issued(tx).await;
    let n = s.receipt.session;
    let token = format!("b{n:047x}");
    let browser = format!("b{n:042x}");
    let mut claims = serde_json::json!({"subject":format!("bind-{n}"),"email":format!("linuxdo-bind-{n}@linuxdo-connect.invalid"),"username":"fixture","suggested_display_name":format!(" {} ","\u{6797}".repeat(103)),"suggested_avatar_url":AVATAR});
    if targeted {
        claims["compat_email"] = u.email.clone().into();
    }
    let receipt = PreparedSession::new(PendingLinuxDoFixture {
        intent: LinuxDoFixtureIntent::Login,
        token: &token,
        browser: &browser,
        redirect: "/usage",
        promo: None,
        claims: &claims,
    })
    .unwrap()
    .issue(tx)
    .await
    .unwrap();
    (
        Session {
            receipt,
            token,
            browser,
        },
        u,
    )
}
async fn apply(
    tx: &Transaction<'_>,
    s: &Session,
    u: &Identity,
    name: bool,
    avatar: bool,
) -> Result<Staged, ProfileError> {
    let input = crate::profile::LinuxDoFixtureBindLogin {
        receipt: s.receipt,
        token: &s.token,
        browser: &s.browser,
        verified: u,
        choice: Choice {
            adopt_name: name,
            adopt_avatar: avatar,
        },
    };
    let result = stage(tx, input, "UTC").await?;
    result.recheck(tx, s.receipt, u).await?;
    Ok(result)
}
async fn restored(tx: &Transaction<'_>, s: &Session, u: &Identity) -> bool {
    tx.query_one("SELECT u.username='' AND s.consumed_at IS NULL
        AND NOT EXISTS(SELECT FROM public.auth_identities WHERE user_id=u.id)
        AND NOT EXISTS(SELECT FROM public.identity_adoption_decisions WHERE pending_auth_session_id=s.id)
        AND NOT EXISTS(SELECT FROM public.user_avatars WHERE user_id=u.id)
        FROM public.users u, public.pending_auth_sessions s WHERE u.id=$1 AND s.id=$2",&[&u.id,&s.receipt.session]).await.unwrap().get(0)
}
async fn combinations(targeted: bool) {
    let mut client = writer().await;
    let mut tx = client.transaction().await.unwrap();
    let (s, u) = setup(&tx, targeted).await;
    for (name, avatar) in [(false, false), (true, false), (false, true), (true, true)] {
        let unit = tx.transaction().await.unwrap();
        assert!(matches!(
            apply(&unit, &s, &u, name, avatar).await,
            Ok(Staged::Checked { .. })
        ));
        let expected = "\u{6797}".repeat(100);
        let valid:bool=unit.query_one("SELECT EXISTS(SELECT FROM public.pending_auth_sessions s
            JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
            JOIN public.auth_identities i ON i.id=d.identity_id
            JOIN public.users u ON u.id=i.user_id LEFT JOIN public.user_avatars a ON a.user_id=u.id
            WHERE s.id=$1 AND s.consumed_at IS NULL AND u.id=$2 AND (s.target_user_id IS NOT NULL)=$3
              AND (s.target_user_id IS NULL OR s.target_user_id=u.id)
              AND i.provider_type='linuxdo' AND i.provider_key='linuxdo' AND i.provider_subject=s.provider_subject
              AND i.metadata @> s.upstream_identity_claims
              AND d.adopt_display_name=$4 AND d.adopt_avatar=$5
              AND u.username=CASE WHEN $4 THEN $6::text ELSE '' END
              AND (i.metadata->>'display_name') IS NOT DISTINCT FROM CASE WHEN $4 THEN $6::text END
              AND (i.metadata->>'avatar_url') IS NOT DISTINCT FROM CASE WHEN $5 THEN $7::text END
              AND a.url IS NOT DISTINCT FROM CASE WHEN $5 THEN $7::text END
              AND u.last_login_at IS NULL AND u.last_active_at IS NULL
              AND NOT EXISTS(SELECT FROM public.user_provider_default_grants WHERE user_id=u.id))",
            &[&s.receipt.session,&u.id,&targeted,&name,&avatar,&expected,&AVATAR]).await.unwrap().get(0);
        unit.rollback().await.unwrap();
        assert!(restored(&tx, &s, &u).await);
        assert!(
            valid,
            "missing staged identity or bad adoption: targeted={targeted} name={name} avatar={avatar}"
        );
    }
    tx.rollback().await.unwrap();
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn targeted_choice_stages_all_four_edits() {
    combinations(true).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn untargeted_choice_stages_all_four_edits() {
    combinations(false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn conflicting_decision_after_profile_update_rolls_back_the_whole_unit() {
    let mut c = writer().await;
    let mut tx = c.transaction().await.unwrap();
    let (s, u) = setup(&tx, true).await;
    let unit = tx.transaction().await.unwrap();
    unit.execute("INSERT INTO public.identity_adoption_decisions(pending_auth_session_id,adopt_display_name,adopt_avatar) VALUES($1,false,false)",&[&s.receipt.session]).await.unwrap();
    let result = apply(&unit, &s, &u, true, true).await;
    let partial:bool=unit.query_one("SELECT EXISTS(SELECT FROM public.auth_identities i JOIN public.users u ON i.user_id=u.id WHERE u.id=$1 AND length(u.username)=100)",&[&u.id]).await.unwrap().get(0);
    unit.rollback().await.unwrap();
    assert!(restored(&tx, &s, &u).await);
    tx.rollback().await.unwrap();
    assert!(matches!(result, Err(ProfileError::IdentityConflict)));
    assert!(partial, "test never reached a partial write");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn second_factor_and_admin_gate_never_stage_edits() {
    let mut c = writer().await;
    let tx = c.transaction().await.unwrap();
    let (s, u) = setup(&tx, false).await;
    tx.execute(
        "UPDATE public.users SET totp_enabled=true WHERE id=$1",
        &[&u.id],
    )
    .await
    .unwrap();
    let user = read_identity_row(&tx, u.id).await.unwrap();
    assert!(matches!(
        apply(&tx, &s, &user, true, true).await,
        Ok(Staged::SecondFactor)
    ));
    tx.execute(
        "UPDATE public.settings SET value='true' WHERE key='backend_mode_enabled'",
        &[],
    )
    .await
    .unwrap();
    assert!(matches!(
        apply(&tx, &s, &user, true, true).await,
        Ok(Staged::AdminOnly)
    ));
    assert!(restored(&tx, &s, &u).await);
    tx.rollback().await.unwrap();
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn requested_absent_avatar_cannot_create_partial_identity() {
    let mut c = writer().await;
    let tx = c.transaction().await.unwrap();
    let (s, u) = issued(&tx).await;
    let result = apply(&tx, &s, &u, true, true).await;
    assert!(restored(&tx, &s, &u).await);
    tx.rollback().await.unwrap();
    assert!(matches!(result, Err(ProfileError::Missing)));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn owner_insert_after_guard_never_merges_or_transfers_claims() {
    use crate::profile::pending_linuxdo::confirm::NewIdentityOwner;
    let mut c = writer().await;
    let mut tx = c.transaction().await.unwrap();
    let (s, u) = setup(&tx, true).await;
    let other:i64=tx.query_one("INSERT INTO public.users(email,password_hash) VALUES('bind-other-'||txid_current()::text||'@example.invalid','fixture-only') RETURNING id",&[]).await.unwrap().get(0);
    for (id, deleted) in [(u.id, false), (other, false), (other, true)] {
        let unit = tx.transaction().await.unwrap();
        let Guard::Checked {
            display_name,
            avatar,
            ..
        } = check(&unit, &s, &u).await.unwrap()
        else {
            panic!("not eligible")
        };
        let edits = Choice {
            adopt_name: true,
            adopt_avatar: true,
        }
        .select(Some(&display_name), Some(&avatar))
        .unwrap();
        // Simulate a second claimant winning after inspect but before INSERT.
        let existing:i64=unit.query_one("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject,metadata)
            SELECT $1,provider_type,provider_key,provider_subject,'{}'::jsonb FROM public.pending_auth_sessions WHERE id=$2 RETURNING id",&[&id,&s.receipt.session]).await.unwrap().get(0);
        if deleted {
            unit.execute(
                "UPDATE public.users SET deleted_at=now() WHERE id=$1",
                &[&id],
            )
            .await
            .unwrap();
        }
        let result = edits
            .insert_choice_identity(&unit, s.receipt, NewIdentityOwner::VerifiedExisting(u.id))
            .await;
        let same:bool=unit.query_one("SELECT user_id=$1 AND metadata='{}'::jsonb AND NOT EXISTS(SELECT FROM public.identity_adoption_decisions WHERE identity_id=$2) FROM public.auth_identities WHERE id=$2",&[&id,&existing]).await.unwrap().get(0);
        unit.rollback().await.unwrap();
        assert!(restored(&tx, &s, &u).await);
        assert!(same && matches!(result, Err(ProfileError::IdentityConflict)));
    }
    tx.rollback().await.unwrap();
}

#[path = "linuxdo_bind_reward_tests.rs"]
mod rewards;
