//! Exercise the real write wrapper and observe publication on another connection.
use super::*;
use crate::{
    profile::LinuxDoFixtureChoice,
    registration::staging_tests::{invitation, synthetic_invitation},
    settings::SettingsValues,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct Fixture {
    db: deadpool_postgres::Object,
    store: LocalStore,
    session: Session,
    email: String,
    invite: (String, i64),
    keys: Vec<i64>,
    snapshot: SettingsValues,
}
struct Hold(Arc<AtomicUsize>);
impl Drop for Hold {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
const ADDRESS_KEYS: &[&str] = &[
    "registration_email_blacklist",
    "registration_email_suffix_whitelist",
    "registration_email_domain_quota_enabled",
];
impl Fixture {
    async fn new() -> Self {
        let mut db = writer().await;
        let store = store();
        let tx = db.transaction().await.unwrap();
        let keys = tx
            .query(
                "INSERT INTO public.settings(key,value) VALUES
            ('email_verify_enabled','true'),('registration_enabled','true'),
            ('invitation_code_enabled','true'),('session_binding_enabled','true'),
            ('registration_email_blacklist','[]') RETURNING id",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        let session = Session::issue_only(&tx, "").await;
        let invite = synthetic_invitation(&tx).await;
        let email = format!(
            "rust-panel-54-{}-{}@example.invalid",
            session.receipt.session, invite.1
        );
        let exists: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM public.users WHERE email=$1)",
                &[&email],
            )
            .await
            .unwrap()
            .get(0);
        assert!(!exists);
        tx.commit().await.unwrap();
        let snapshot = store
            .settings(Default::default())
            .unwrap()
            .get_many(ADDRESS_KEYS)
            .await
            .unwrap();
        Self {
            db,
            store,
            session,
            email,
            invite,
            keys,
            snapshot,
        }
    }
    async fn attempt(
        &self,
        prepare: impl FnOnce(&crate::identity::Identity, bool) -> Option<Hold>,
        ready: impl FnOnce(&Hold) -> bool,
    ) -> Result<(Hold, crate::identity::Identity), ProfileError> {
        let signup = crate::profile::LinuxDoFixtureSignup {
            receipt: self.session.receipt,
            token: &self.session.token,
            browser: &self.session.browser,
            email: &self.email,
            password_hash: &"x".repeat(60),
            affiliate_code: None,
            invitation: Some(invitation(&self.invite.0, self.invite.1)),
            quota: None,
            address_policy: &self.snapshot,
            choice: LinuxDoFixtureChoice {
                adopt_name: true,
                adopt_avatar: false,
            },
        };
        self.store
            .complete_linuxdo_fixture_signup(signup, safe, prepare, ready)
            .await
    }
    async fn state(&self) -> (bool, bool, bool, bool) {
        let row = self.db.query_one(
            "SELECT s.consumed_at IS NOT NULL,r.status='used' AND r.used_by IS NOT NULL,
            EXISTS(SELECT 1 FROM public.users u WHERE u.email=$1),
            EXISTS(SELECT 1 FROM public.identity_adoption_decisions d JOIN public.auth_identities i ON i.id=d.identity_id
                JOIN public.users u ON u.id=i.user_id WHERE d.pending_auth_session_id=s.id AND s.provider_subject=i.provider_subject
                  AND u.email=$1 AND u.id=r.used_by AND d.adopt_display_name AND u.username='Local' AND u.signup_source='linuxdo')
            FROM public.pending_auth_sessions s JOIN public.redeem_codes r ON r.id=$2 WHERE s.id=$3",
            &[&self.email,&self.invite.1,&self.session.receipt.session]).await.unwrap();
        (row.get(0), row.get(1), row.get(2), row.get(3))
    }
    async fn clean(mut self) {
        let tx = self.db.transaction().await.unwrap();
        let session = self.session.receipt.session;
        tx.execute(
            "DELETE FROM public.identity_adoption_decisions WHERE pending_auth_session_id=$1",
            &[&session],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.auth_identities i USING public.pending_auth_sessions s,public.users u
             WHERE s.id=$1 AND u.email=$2 AND i.user_id=u.id AND i.provider_type='linuxdo'
             AND i.provider_subject=s.provider_subject",
            &[&session,&self.email],
        ).await.unwrap();
        tx.execute(
            "DELETE FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2",
            &[&session, &self.session.token],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.redeem_codes WHERE id=$1 AND code=$2",
            &[&self.invite.1, &self.invite.0],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.users WHERE email=$1 AND signup_source='linuxdo'",
            &[&self.email],
        )
        .await
        .unwrap();
        assert_eq!(
            tx.execute(
                "DELETE FROM public.settings WHERE id=ANY($1)",
                &[&self.keys]
            )
            .await
            .unwrap(),
            self.keys.len() as u64
        );
        tx.commit().await.unwrap();
    }
}
const EMPTY: (bool, bool, bool, bool) = (false, false, false, false);
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_submissions_publish_one_complete_account_and_one_reservation() {
    let f = Fixture::new().await;
    let drops = Arc::new(AtomicUsize::new(0));
    let count = AtomicUsize::new(0);
    let submit = || {
        f.attempt(
            |user, binding| {
                count.fetch_add(1, Ordering::SeqCst);
                (binding && user.username == "Local" && user.email == f.email)
                    .then(|| Hold(drops.clone()))
            },
            |_| true,
        )
    };
    let (left, right) = tokio::join!(submit(), submit());
    let state = f.state().await;
    let replay = f.attempt(|_, _| Some(Hold(drops.clone())), |_| true).await;
    f.clean().await;
    assert_ne!(left.is_ok(), right.is_ok());
    assert!(replay.is_err());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop((left, right));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(
        state,
        (true, true, true, true),
        "session consumption and signup must publish together"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn lost_proof_drops_reservation_and_rolls_back_all_writes() {
    let f = Fixture::new().await;
    let drops = Arc::new(AtomicUsize::new(0));
    let result = f.attempt(|_, _| Some(Hold(drops.clone())), |_| false).await;
    let state = f.state().await;
    f.clean().await;
    assert!(
        matches!(result, Err(ProfileError::CredentialsChanged)),
        "expired proof reached commit"
    );
    assert_eq!(state, EMPTY);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_address_snapshot_prevents_reservation() {
    let f = Fixture::new().await;
    let drops = Arc::new(AtomicUsize::new(0));
    assert_eq!(f.snapshot.get(ADDRESS_KEYS[0]), Some("[]"));
    f.db.execute(
        "UPDATE public.settings SET value=jsonb_build_array($1::text)::text
         WHERE key='registration_email_blacklist' AND id=ANY($2)",
        &[&f.email, &f.keys],
    )
    .await
    .unwrap();
    let result = f.attempt(|_, _| Some(Hold(drops.clone())), |_| true).await;
    let state = f.state().await;
    f.clean().await;
    assert!(
        matches!(
            result,
            Err(ProfileError::Registration(
                crate::registration::RegistrationError::SettingsChanged
            ))
        ),
        "stale address preflight reached commit"
    );
    assert_eq!(state, EMPTY);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn preparation_failure_keeps_original_receipt_and_invitation_retryable() {
    let f = Fixture::new().await;
    let drops = Arc::new(AtomicUsize::new(0));
    let failed = f.attempt(|_, _| None, |_| true).await;
    let before = f.state().await;
    let retry = f.attempt(|_, _| Some(Hold(drops.clone())), |_| true).await;
    let after = f.state().await;
    f.clean().await;
    assert!(failed.is_err() && retry.is_ok());
    assert_eq!(before, EMPTY);
    assert_eq!(after, (true, true, true, true));
}

async fn interrupt(cancel: bool) {
    let f = Fixture::new().await;
    let drops = Arc::new(AtomicUsize::new(0));
    f.db.batch_execute("BEGIN;SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    let changed=f.db.execute(
        "UPDATE public.settings SET value='false' WHERE key='registration_enabled' AND id=ANY($1)",
        &[&f.keys],
    ).await.unwrap();
    assert_eq!(changed, 1);
    let (signal, mut prepared) = tokio::sync::oneshot::channel();
    let (attempted, rejected, invisible) = {
        let request = f.attempt(
            |_, _| {
                let _ = signal.send(());
                Some(Hold(drops.clone()))
            },
            |_| true,
        );
        tokio::pin!(request);
        let wait = async {
            if (&mut prepared).await.is_err() {
                return false;
            }
            loop {
                let waited: bool =
                    f.db.query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks l WHERE NOT l.granted
                     AND pg_backend_pid()=ANY(pg_blocking_pids(l.pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waited {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
        };
        let observed = tokio::select! {
            _=&mut request=>false,
            seen=tokio::time::timeout(Duration::from_secs(2),wait)=>seen.unwrap_or(false),
        };
        let invisible = f.state().await == EMPTY;
        let rejected = if observed && !cancel {
            f.db.batch_execute("COMMIT").await.unwrap();
            request.await.is_err()
        } else {
            false
        };
        (observed, rejected, invisible)
    };
    if cancel || !attempted {
        f.db.batch_execute("ROLLBACK").await.unwrap();
    }
    let state = f.state().await;
    let released = drops.load(Ordering::SeqCst);
    let retry = if cancel && attempted {
        f.attempt(|_, _| Some(Hold(drops.clone())), |_| true)
            .await
            .is_ok()
    } else {
        false
    };
    f.clean().await;
    assert!(attempted, "no final policy lock after preparation");
    assert!(invisible);
    assert_eq!(state, EMPTY);
    assert_eq!(released, 1);
    assert!(if cancel { retry } else { rejected });
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancellation_during_final_check_releases_hold_and_allows_retry() {
    interrupt(true).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn late_policy_change_after_reservation_rolls_back_everything() {
    interrupt(false).await;
}

async fn denied_address(key: &str, raw: &str) {
    let mut f = Fixture::new().await;
    let update = if key == ADDRESS_KEYS[0] {
        serde_json::json!([f.email]).to_string()
    } else {
        raw.to_owned()
    };
    if key == ADDRESS_KEYS[1] {
        let quota=f.db.query_one(
            "INSERT INTO public.settings(key,value) VALUES ('registration_email_domain_quota_enabled','true') RETURNING id",&[],
        ).await.unwrap();
        f.keys.push(quota.get(0));
    }
    let switched =
        f.db.execute(
            "UPDATE public.settings SET key=$1,value=$2
         WHERE key='registration_email_blacklist' AND id=ANY($3)",
            &[&key, &update, &f.keys],
        )
        .await
        .unwrap();
    f.snapshot = f
        .store
        .settings(Default::default())
        .unwrap()
        .get_many(ADDRESS_KEYS)
        .await
        .unwrap();
    let drops = Arc::new(AtomicUsize::new(0));
    let result = f.attempt(|_, _| Some(Hold(drops.clone())), |_| true).await;
    let state = f.state().await;
    f.clean().await;
    assert_eq!(switched, 1);
    assert!(
        matches!(
            result,
            Err(ProfileError::Registration(
                crate::registration::RegistrationError::InvalidInput
            ))
        ),
        "matching policy snapshot was treated as authorization"
    );
    assert_eq!(state, EMPTY);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn matching_blacklist_snapshot_cannot_authorize_denied_mailbox() {
    denied_address(ADDRESS_KEYS[0], "").await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn unmet_suffix_requires_a_real_quota_capability() {
    denied_address(ADDRESS_KEYS[1], r#"["@else.invalid"]"#).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn fixture_cannot_publish_an_owner_outside_its_login_namespace() {
    let mut f = Fixture::new().await;
    f.email = format!(
        "rust-nonlogin-{}@example.invalid",
        f.session.receipt.session
    );
    let result = f.attempt(|_, _| Some(Hold(Arc::default())), |_| true).await;
    let state = f.state().await;
    f.clean().await;
    assert!(
        matches!(result, Err(ProfileError::Missing)),
        "signup published an owner the fixture cannot resolve"
    );
    assert_eq!(state, EMPTY);
}

// Regression coverage for the shared transaction wrapper. A deferred unique
// violation fails COMMIT itself, not the statement creating the reservation.
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn commit_error_drops_private_hold_without_replaying_the_operation() {
    let f = Fixture::new().await;
    let drops = Arc::new(AtomicUsize::new(0));
    let attempts = AtomicUsize::new(0);
    let result = f
        .store
        .identity_write(async |tx| {
            tx.batch_execute(
                "CREATE TEMP TABLE fixture_commit_guard
             (v integer UNIQUE DEFERRABLE INITIALLY DEFERRED) ON COMMIT DROP;
             INSERT INTO fixture_commit_guard VALUES(1),(1)",
            )
            .await
            .map_err(read_error)?;
            let request = CreationRequest::new(
                f.session.receipt,
                &f.session.token,
                &f.session.browser,
                &f.email,
            )?;
            let locked = request.lock(tx, safe).await?;
            let staged = locked
                .stage_signup(
                    &"x".repeat(60),
                    Some(invitation(&f.invite.0, f.invite.1)),
                    None,
                    Default::default(),
                    &f.snapshot,
                )
                .await?;
            assert!(staged.user_id > 0);
            assert!(pending_logout::consume_locked(tx, f.session.receipt.session).await?);
            attempts.fetch_add(1, Ordering::SeqCst);
            Ok(Hold(drops.clone()))
        })
        .await;
    let state = f.state().await;
    f.clean().await;
    assert!(matches!(result, Err(ProfileError::OutcomeUnknown)));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(state, EMPTY);
}

#[path = "linuxdo_grant_tests.rs"]
mod grants;

#[path = "linuxdo_bind_completion_tests.rs"]
mod bind_completion;
