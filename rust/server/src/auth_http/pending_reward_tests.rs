//! Only generated promo codes and a dedicated synthetic inviter in the disposable database.
use super::*;
struct Rewards {
    f: Fixture,
    owner: i64,
    referral: String,
    original: String,
    replacement: String,
}
#[derive(Debug, PartialEq)]
struct State {
    profile: bool,
    bound: bool,
    count: i32,
    uses: i32,
    other: i32,
    credited: bool,
    logged_in: bool,
}
impl Rewards {
    async fn new(enabled: bool, count: i32) -> Self {
        Self::seed(enabled, count, true).await
    }
    async fn seed(enabled: bool, count: i32, with_promo: bool) -> Self {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let original = format!("FIX-A-{n}");
        let replacement = format!("FIX-B-{n}");
        let pending = format!("  {} ", original.to_ascii_lowercase());
        let mut f = Fixture::with_promo(with_promo.then_some(pending.as_str())).await;
        let tx = f.db.transaction().await.unwrap();
        let owner: i64 = tx
            .query_one(
                "INSERT INTO public.users(email,password_hash,role,status)
             VALUES($1,repeat('x',60),'user','active') RETURNING id",
                &[&format!("rust-panel-57-{n}-2@example.invalid")],
            )
            .await
            .unwrap()
            .get(0);
        let code = format!("REF-{owner}_A");
        tx.execute(
            "INSERT INTO public.user_affiliates(user_id,aff_code,aff_count) VALUES($1,$2,$3)",
            &[&owner, &code, &count],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO public.promo_codes(code,bonus_amount,max_uses,used_count)
                    VALUES($1,2.75,1,0),($2,9,1,0)",
            &[&original, &replacement],
        )
        .await
        .unwrap();
        let switches = tx.query(
            "INSERT INTO public.settings(key,value) VALUES
            ('affiliate_enabled',$1),('promo_code_enabled',$1),('default_balance','1.25') RETURNING id",
            &[&enabled.to_string()],
        ).await.unwrap();
        f.keys.extend(switches.iter().map(|r| r.get::<_, i64>(0)));
        tx.commit().await.unwrap();
        let referral = format!("  {}\t", code.to_ascii_lowercase());
        Self {
            f,
            owner,
            referral,
            original,
            replacement,
        }
    }
    async fn submit(&self) -> Result<Value, Response> {
        self.f
            .submit_with(PASSWORD, &self.referral, &self.replacement)
            .await
    }
    async fn state(&self) -> State {
        let row = self.f.db.query_one(
            "SELECT coalesce(length(child.aff_code)=12,false),coalesce(child.inviter_id=$1,false),parent.aff_count,
             a.used_count,b.used_count,coalesce(u.balance=4 AND u.total_recharged=2.75 AND EXISTS(
               SELECT 1 FROM public.promo_code_usages x WHERE x.user_id=u.id AND x.promo_code_id=a.id AND x.bonus_amount=2.75),false),
             u.last_login_at IS NOT NULL AND u.last_active_at IS NOT NULL AND EXISTS(
               SELECT 1 FROM public.auth_identities i WHERE i.user_id=u.id AND i.provider_type='email'
                AND i.provider_subject=u.email AND i.verified_at IS NOT NULL AND i.metadata->>'source'='auth_service_login_backfill')
             AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants d WHERE d.user_id=u.id)
             FROM public.user_affiliates parent JOIN public.promo_codes a ON a.code=$2 JOIN public.promo_codes b ON b.code=$3
             LEFT JOIN public.users u ON u.email=$4 LEFT JOIN public.user_affiliates child ON child.user_id=u.id
             WHERE parent.user_id=$1",
            &[&self.owner, &self.original, &self.replacement, &self.f.email],
        ).await.unwrap();
        State {
            profile: row.get(0),
            bound: row.get(1),
            count: row.get(2),
            uses: row.get(3),
            other: row.get(4),
            credited: row.get(5),
            logged_in: row.get(6),
        }
    }
    async fn uncredited(&self) -> bool {
        self.f.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM public.users u WHERE u.email=$1 AND u.balance=1.25
             AND u.total_recharged=0 AND NOT EXISTS (SELECT 1 FROM public.promo_code_usages x WHERE x.user_id=u.id))",
            &[&self.f.email],
        ).await.unwrap().get(0)
    }
    async fn clean(mut self) {
        let tx = self.f.db.transaction().await.unwrap();
        let removed = tx
            .execute(
                "DELETE FROM public.promo_codes WHERE code IN ($1,$2)",
                &[&self.original, &self.replacement],
            )
            .await
            .unwrap();
        let owner=tx.execute(
            "DELETE FROM public.users WHERE id=$1 AND email LIKE 'rust-panel-57-%@example.invalid'",
            &[&self.owner],
        ).await.unwrap();
        tx.commit().await.unwrap();
        self.f.clean().await;
        assert_eq!((removed, owner), (2, 1));
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_signup_binds_once_and_only_credits_the_pending_promo() {
    let r = Rewards::new(true, 7).await;
    let (a, b) = tokio::join!(r.submit(), r.submit());
    let winners = usize::from(a.is_ok()) + usize::from(b.is_ok());
    let usable = match a.or(b) {
        Ok(pair) => r.f.usable(&pair).await,
        Err(_) => false,
    };
    let replay = r.submit().await.is_ok();
    let state = r.state().await;
    r.clean().await;
    assert_eq!(winners, 1);
    assert!(usable && !replay);
    assert_eq!(
        state,
        State {
            profile: true,
            bound: true,
            count: 8,
            uses: 1,
            other: 0,
            credited: true,
            logged_in: true
        }
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_rewards_still_create_profile_and_backfill_login() {
    let r = Rewards::new(false, 7).await;
    let committed = r.submit().await.is_ok();
    let state = r.state().await;
    let unchanged = r.uncredited().await;
    r.clean().await;
    assert!(unchanged);
    assert!(committed);
    assert_eq!(
        state,
        State {
            profile: true,
            bound: false,
            count: 7,
            uses: 0,
            other: 0,
            credited: false,
            logged_in: true
        }
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn failed_inviter_increment_is_isolated_from_promo_and_login() {
    let r = Rewards::new(true, i32::MAX).await;
    let committed = r.submit().await.is_ok();
    let state = r.state().await;
    r.clean().await;
    assert!(committed);
    assert_eq!(
        state,
        State {
            profile: true,
            bound: false,
            count: i32::MAX,
            uses: 1,
            other: 0,
            credited: true,
            logged_in: true
        }
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn exhausted_original_cannot_fall_back_to_request_promo() {
    let r = Rewards::new(true, 0).await;
    r.f.db
        .execute(
            "UPDATE public.promo_codes SET used_count=max_uses WHERE code=$1",
            &[&r.original],
        )
        .await
        .unwrap();
    let committed = r.submit().await.is_ok();
    let state = r.state().await;
    let unchanged = r.uncredited().await;
    r.clean().await;
    assert!(unchanged);
    assert!(committed);
    assert_eq!(
        state,
        State {
            profile: true,
            bound: true,
            count: 1,
            uses: 1,
            other: 0,
            credited: false,
            logged_in: true
        }
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_pending_promo_invalidates_original_receipt_before_any_reward() {
    let r = Rewards::new(true, 2).await;
    r.f.db.execute(
        "UPDATE public.pending_auth_sessions SET local_flow_state=jsonb_set(local_flow_state,'{promo_code}',to_jsonb($1::text))
         WHERE session_token=$2", &[&r.replacement,&r.f.token],
    ).await.unwrap();
    let rejected = r.submit().await.is_err();
    let state = r.state().await;
    let retryable = r.f.reusable();
    let before = r.f.persisted().await;
    r.clean().await;
    assert!(rejected && retryable);
    assert_eq!(before, (false, false));
    assert_eq!(
        state,
        State {
            profile: false,
            bound: false,
            count: 2,
            uses: 0,
            other: 0,
            credited: false,
            logged_in: false
        }
    );
}

async fn pending_credit(cancel: bool) {
    use tokio::time::{Duration, sleep, timeout};
    let r = Rewards::new(true, 4).await;
    r.f.db
        .batch_execute("BEGIN;SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    r.f.db
        .query_one(
            "SELECT id FROM public.promo_codes WHERE code=$1 FOR UPDATE",
            &[&r.original],
        )
        .await
        .unwrap();
    let (observed, private, published) = {
        let request = r.submit();
        tokio::pin!(request);
        let blocked = async {
            loop {
                let waited:bool=r.f.db.query_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_locks l WHERE NOT l.granted AND pg_backend_pid()=ANY(pg_blocking_pids(l.pid)))",
                    &[],
                ).await.unwrap().get(0);
                if waited {
                    return;
                }
                sleep(Duration::from_millis(5)).await;
            }
        };
        let observed = tokio::select! {_=&mut request=>false,result=timeout(Duration::from_secs(5),blocked)=>result.is_ok()};
        let state = r.state().await;
        let private = observed
            && state.bound
            && state.count == 5
            && state.uses == 0
            && !state.logged_in
            && !r.f.reusable()
            && r.f.panel.auth_state.fixture_slots() == (1, 1)
            && r.f.persisted().await == (true, true);
        let published = if observed && !cancel {
            // Disable the locked code. The lookup must see the current row.
            r.f.db
                .execute(
                    "UPDATE public.promo_codes SET status='disabled' WHERE code=$1",
                    &[&r.original],
                )
                .await
                .unwrap();
            r.f.db.batch_execute("COMMIT").await.unwrap();
            request.await.is_ok()
        } else {
            false
        };
        (observed, private, published)
    };
    if !observed || cancel {
        r.f.db.batch_execute("ROLLBACK").await.unwrap();
    }
    let slots = r.f.panel.auth_state.fixture_slots();
    let replay = r.submit().await.is_ok();
    let state = r.state().await;
    let unchanged = r.uncredited().await;
    r.clean().await;
    assert!(unchanged);
    assert!(observed, "no post-commit promo lock wait");
    assert!(private && !replay);
    assert_eq!(published, !cancel);
    assert_eq!(slots, (usize::from(!cancel), 0));
    assert_eq!(
        state,
        State {
            profile: true,
            bound: true,
            count: 5,
            uses: 0,
            other: 0,
            credited: false,
            logged_in: !cancel
        }
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn locked_promo_stays_private_until_login_and_observes_disable() {
    pending_credit(false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancellation_during_promo_never_publishes_or_replays() {
    pending_credit(true).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn no_server_promo_never_uses_a_form_replacement() {
    let r = Rewards::seed(true, 0, false).await;
    let ok = r.submit().await.is_ok();
    let state = r.state().await;
    let unchanged = r.uncredited().await;
    r.clean().await;
    assert!(ok && unchanged);
    assert_eq!(
        state,
        State {
            profile: true,
            bound: true,
            count: 1,
            uses: 0,
            other: 0,
            credited: false,
            logged_in: true
        }
    );
}
