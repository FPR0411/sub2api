//! The observer uses a different connection from the transaction under test.
use super::*;
use crate::{
    StoreError,
    identity::{Identity, read_identity_row},
    profile::LinuxDoFixtureBindLogin,
};
struct Existing {
    f: Fixture,
    user: Identity,
    saved: Vec<(i64, String)>,
}
impl Existing {
    async fn new(selected: bool) -> Self {
        let mut f = Fixture::new().await;
        let tx = f.db.transaction().await.unwrap();
        let mut saved = Vec::new();
        for (key, value) in [
            ("backend_mode_enabled", "false"),
            ("auth_source_default_linuxdo_grant_on_first_bind", "true"),
            ("auth_source_default_linuxdo_balance", "2.25"),
            ("auth_source_default_linuxdo_concurrency", "3"),
            ("auth_source_default_linuxdo_subscriptions", "[]"),
            ("default_subscriptions", "[]"),
        ] {
            let row = tx
                .query_opt(
                    "SELECT id,value FROM public.settings WHERE key=$1 FOR UPDATE",
                    &[&key],
                )
                .await
                .unwrap();
            let id:i64=tx.query_one("INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=excluded.value RETURNING id",&[&key,&value]).await.unwrap().get(0);
            match row {
                Some(r) => saved.push((id, r.get(1))),
                None => f.keys.push(id),
            }
        }
        let id=tx.query_one("INSERT INTO public.users(email,password_hash,role,status,balance,concurrency) VALUES($1,'fixture-only','user','active',4.5,7) RETURNING id",&[&f.email]).await.unwrap().get(0);
        let user = read_identity_row(&tx, id).await.unwrap();
        tx.commit().await.unwrap();
        if selected {
            let s = &mut f.session;
            s.receipt = f
                .store
                .select_linuxdo_fixture_account(
                    s.receipt,
                    &s.token,
                    &s.browser,
                    &f.email,
                    PendingAccountAction::SendCode,
                    safe,
                )
                .await
                .unwrap()
                .unwrap()
                .0;
        }
        Self { f, user, saved }
    }
    async fn submit(
        &self,
        prepare: impl FnOnce(&Identity, bool) -> Option<Hold>,
        ready: impl FnOnce(&Hold) -> bool,
    ) -> Result<(Hold, Identity), ProfileError> {
        let s = &self.f.session;
        self.f
            .store
            .complete_linuxdo_fixture_bind_login(
                LinuxDoFixtureBindLogin {
                    receipt: s.receipt,
                    token: &s.token,
                    browser: &s.browser,
                    verified: &self.user,
                    choice: LinuxDoFixtureChoice {
                        adopt_name: true,
                        adopt_avatar: false,
                    },
                },
                prepare,
                ready,
            )
            .await
    }
    async fn state(&self) -> (bool, bool, bool, bool) {
        let r=self.f.db.query_one("SELECT s.consumed_at IS NOT NULL,
        EXISTS(SELECT FROM public.auth_identities i JOIN public.identity_adoption_decisions d ON i.id=d.identity_id WHERE i.user_id=u.id AND i.provider_subject=s.provider_subject AND d.pending_auth_session_id=s.id AND d.adopt_display_name),
        EXISTS(SELECT FROM public.user_provider_default_grants WHERE user_id=u.id AND provider_type='linuxdo' AND grant_reason='first_bind'),
        CASE WHEN s.consumed_at IS NULL THEN u.username='' AND u.balance=4.5 AND u.concurrency=7 AND s.xmin::text::bigint=$3 AND NOT EXISTS(SELECT FROM public.auth_identities WHERE user_id=u.id) ELSE u.username='Local' AND u.balance=6.75 AND u.concurrency=10 END
        FROM public.pending_auth_sessions s,public.users u WHERE s.id=$1 AND u.id=$2",&[&self.f.session.receipt.session,&self.user.id,&self.f.session.receipt.session_version]).await.unwrap();
        (r.get(0), r.get(1), r.get(2), r.get(3))
    }
    async fn clean(mut self) {
        let tx = self.f.db.transaction().await.unwrap();
        let sid = self.f.session.receipt.session;
        let id = self.user.id;
        for (key, value) in self.saved {
            tx.execute(
                "UPDATE public.settings SET value=$2 WHERE id=$1",
                &[&key, &value],
            )
            .await
            .unwrap();
        }
        tx.execute(
            "DELETE FROM public.identity_adoption_decisions WHERE pending_auth_session_id=$1",
            &[&sid],
        )
        .await
        .unwrap();
        tx.execute("DELETE FROM public.auth_identities i USING public.pending_auth_sessions s WHERE s.id=$1 AND i.user_id=$2 AND i.provider_type='linuxdo' AND i.provider_subject=s.provider_subject",&[&sid,&id]).await.unwrap();
        tx.execute(
            "DELETE FROM public.pending_auth_sessions WHERE id=$1 AND session_token=$2",
            &[&sid, &self.f.session.token],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.user_provider_default_grants WHERE user_id=$1",
            &[&id],
        )
        .await
        .unwrap();
        assert_eq!(
            tx.execute(
                "DELETE FROM public.users WHERE id=$1 AND email=$2",
                &[&id, &self.f.email]
            )
            .await
            .unwrap(),
            1
        );
        tx.commit().await.unwrap();
        self.f.clean().await;
    }
}
const ORIGINAL: (bool, bool, bool, bool) = (false, false, false, true);
const DONE: (bool, bool, bool, bool) = (true, true, true, true);
fn updated(u: &Identity) -> bool {
    u.username == "Local" && u.balance.parse::<f64>() == Ok(6.75) && u.concurrency == 10
}
async fn race(selected: bool) {
    let x = Existing::new(selected).await;
    let drops = Arc::new(AtomicUsize::new(0));
    let calls = AtomicUsize::new(0);
    let run = || {
        x.submit(
            |u, bound| {
                calls.fetch_add(1, Ordering::SeqCst);
                (bound && updated(u) && u.id == x.user.id).then(|| Hold(drops.clone()))
            },
            |_| true,
        )
    };
    let (a, b) = tokio::join!(run(), run());
    let replay = run().await;
    let state = x.state().await;
    x.clean().await;
    assert_ne!(
        a.is_ok(),
        b.is_ok(),
        "exactly one reservation should escape"
    );
    assert!(replay.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(state, DONE);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    let (held, user) = a.or(b).unwrap();
    assert!(updated(&user));
    drop(held);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_untargeted_choice_has_one_winner() {
    race(false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_selected_choice_has_one_winner() {
    race(true).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn failed_preparation_rolls_back_and_allows_explicit_retry() {
    let x = Existing::new(true).await;
    let failed = x.submit(|_, _| None, |_| true).await;
    let before = x.state().await;
    let result = x.submit(|_, _| Some(Hold(Arc::default())), |_| true).await;
    let after = x.state().await;
    x.clean().await;
    assert!(matches!(failed, Err(ProfileError::Store(StoreError::Busy))));
    assert_eq!(before, ORIGINAL);
    assert!(result.is_ok());
    assert_eq!(after, DONE);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn lost_reservation_rolls_back_consumption_and_all_edits() {
    let x = Existing::new(false).await;
    let drops = Arc::new(AtomicUsize::new(0));
    let result = x.submit(|_, _| Some(Hold(drops.clone())), |_| false).await;
    let state = x.state().await;
    x.clean().await;
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(matches!(result, Err(ProfileError::CredentialsChanged)));
    assert_eq!(state, ORIGINAL);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancellation_while_consumption_waits_releases_hold_and_restores_choice() {
    let x = Existing::new(false).await;
    let drops = Arc::new(AtomicUsize::new(0));
    let db = &x.f.db;
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'; LOCK TABLE public.pending_auth_sessions IN SHARE MODE").await.unwrap();
    let waited = {
        let request = x.submit(|_, _| Some(Hold(drops.clone())), |_| true);
        tokio::pin!(request);
        let block = wait_for_write(db);
        tokio::select! {_=&mut request=>false,r=tokio::time::timeout(Duration::from_secs(3),block)=>r.is_ok()}
    };
    let hidden = x.state().await;
    db.batch_execute("ROLLBACK").await.unwrap();
    let retry = x.submit(|_, _| Some(Hold(Arc::default())), |_| true).await;
    let after = x.state().await;
    x.clean().await;
    assert!(waited, "no pending consumption attempted");
    assert_eq!(hidden, ORIGINAL);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(retry.is_ok());
    assert_eq!(after, DONE);
}

async fn wait_for_write(db: &deadpool_postgres::Object) {
    loop {
        let seen:bool=db.query_one("SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND relation='public.pending_auth_sessions'::regclass AND mode='RowExclusiveLock' AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",&[]).await.unwrap().get(0);
        if seen {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[derive(Clone, Copy)]
enum Change {
    Duplicate,
    EmailPolicy,
    Grant,
}
async fn changed_while_waiting(change: Change) {
    let x = Existing::new(false).await;
    let drops = Arc::new(AtomicUsize::new(0));
    let db = &x.f.db;
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'; LOCK TABLE public.pending_auth_sessions IN SHARE MODE").await.unwrap();
    let alt = format!(" {} ", x.user.email.to_ascii_uppercase());
    let (waited, result, extra) = {
        let request = x.submit(|_, _| Some(Hold(drops.clone())), |_| true);
        tokio::pin!(request);
        let (early, waited) = tokio::select! {r=&mut request=>(Some(r),false),r=tokio::time::timeout(Duration::from_secs(3),wait_for_write(db))=>(None,r.is_ok())};
        let extra=match change {
            Change::Duplicate=>Some(db.query_one("INSERT INTO public.users(email,password_hash) VALUES($1,'fixture-only') RETURNING id",&[&alt]).await.unwrap().get::<_,i64>(0)),
            Change::EmailPolicy=>{db.execute("UPDATE public.settings SET value='false' WHERE key='email_verify_enabled' AND id=ANY($1)",&[&x.f.keys]).await.unwrap();None},
            Change::Grant=>{db.execute("UPDATE public.settings SET value='7.25' WHERE key='auth_source_default_linuxdo_balance'",&[]).await.unwrap();None},
        };
        db.batch_execute("COMMIT").await.unwrap();
        (
            waited,
            match early {
                Some(r) => r,
                None => request.await,
            },
            extra,
        )
    };
    if let Some(id) = extra {
        db.execute(
            "DELETE FROM public.users WHERE id=$1 AND email=$2",
            &[&id, &alt],
        )
        .await
        .unwrap();
    }
    let state = x.state().await;
    x.clean().await;
    assert!(waited);
    assert_eq!(
        state, ORIGINAL,
        "consumed after inputs changed during final wait"
    );
    match change {
        Change::Duplicate => assert!(matches!(result, Err(ProfileError::AmbiguousEmail))),
        Change::EmailPolicy => assert!(matches!(result, Err(ProfileError::CredentialsChanged))),
        Change::Grant => assert!(matches!(
            result,
            Err(ProfileError::Registration(
                crate::registration::RegistrationError::SettingsChanged
            ))
        )),
    }
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn last_wait_rechecks_email_uniqueness() {
    changed_while_waiting(Change::Duplicate).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn last_wait_rechecks_choice_settings() {
    changed_while_waiting(Change::EmailPolicy).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn policy_disabled_is_passed_to_the_reservation() {
    let x = Existing::new(false).await;
    x.f.db.execute("UPDATE public.settings SET value='false' WHERE key='session_binding_enabled' AND id=ANY($1)",&[&x.f.keys]).await.unwrap();
    let outcome = x
        .submit(
            |_, binding| (!binding).then(|| Hold(Arc::default())),
            |_| true,
        )
        .await;
    let state = x.state().await;
    x.clean().await;
    assert!(outcome.is_ok());
    assert_eq!(state, DONE);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn enrolled_or_restricted_owner_cannot_prepare() {
    let mut x = Existing::new(false).await;
    let calls = AtomicUsize::new(0);
    let prepare = |_: &Identity, _: bool| {
        calls.fetch_add(1, Ordering::SeqCst);
        Some(Hold(Arc::default()))
    };
    x.f.db
        .execute(
            "UPDATE public.users SET totp_enabled=true WHERE id=$1",
            &[&x.user.id],
        )
        .await
        .unwrap();
    x.user.totp_enabled = true;
    let enrolled = x.submit(prepare, |_| true).await;
    x.f.db
        .execute(
            "UPDATE public.users SET totp_enabled=false WHERE id=$1",
            &[&x.user.id],
        )
        .await
        .unwrap();
    x.user.totp_enabled = false;
    x.f.db.execute("UPDATE public.settings SET value='true' WHERE key='backend_mode_enabled' AND id=ANY($1)",&[&x.f.keys]).await.unwrap();
    let gated = x.submit(prepare, |_| true).await;
    let state = x.state().await;
    x.clean().await;
    assert!(enrolled.is_err() && gated.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(state, ORIGINAL);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn last_wait_rechecks_exact_grant_snapshot() {
    changed_while_waiting(Change::Grant).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_password_snapshot_never_prepares_or_commits() {
    let x = Existing::new(false).await;
    let calls = AtomicUsize::new(0);
    x.f.db
        .execute(
            "UPDATE public.users SET password_hash='fixture-replaced' WHERE id=$1",
            &[&x.user.id],
        )
        .await
        .unwrap();
    let result = x
        .submit(
            |_, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                Some(Hold(Arc::default()))
            },
            |_| true,
        )
        .await;
    let state = x.state().await;
    x.clean().await;
    assert!(matches!(result, Err(ProfileError::CredentialsChanged)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(state, ORIGINAL);
}
