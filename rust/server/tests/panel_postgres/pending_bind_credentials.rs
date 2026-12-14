//! Only the issuing test router can check synthetic credentials. Completion requires an additional opt-in.
use super::*;
use sub2api_auth::password::PasswordWorker;
use zeroize::Zeroizing;
const PASSWORD: &str = "  a  "; // Valid login password, not a valid signup password.
const MODE: &str = "backend_mode_enabled";
const BAD: &str = "INVALID_CREDENTIALS";
const ADMIN: &str = "BACKEND_MODE_ADMIN_ONLY";
const TARGET: &str = "PENDING_AUTH_TARGET_USER_MISMATCH";
struct Probe {
    b: Binding,
    jar: Jar,
    token: String,
    raw: String,
    second: i64,
    other: String,
}
fn enabled(mock: &Mock) -> crate::RuntimeConfig {
    let mut cfg = config(mock);
    cfg.linuxdo_connect.local_login_fixture = true;
    cfg.linuxdo_connect.local_bind_login_fixture = true;
    cfg
}
impl Probe {
    async fn start(mock: &Mock, compat: bool) -> Self {
        Self::configured(enabled(mock), compat).await
    }
    async fn configured(cfg: crate::RuntimeConfig, compat: bool) -> Self {
        let (mut b, jar, q) = configured_login(cfg).await;
        let (second, other, _) = b.f.user("user").await;
        let worker = PasswordWorker::new(Default::default()).unwrap();
        let hash = worker.hash(PASSWORD.as_bytes()).await.unwrap();
        let n =
            b.f.db
                .execute(
                    "UPDATE public.users SET password_hash=$1 WHERE id IN ($2,$3)",
                    &[&hash.expose_hash(), &b.id, &second],
                )
                .await
                .unwrap();
        assert_eq!(n, 2);
        b.set(VERIFY, "true").await;
        b.set("turnstile_enabled", "false").await;
        let q = if compat { matched(&b, &q) } else { q };
        let (b, token, raw) = handoff(b, &jar, &q).await;
        Self {
            b,
            jar,
            token,
            raw,
            second,
            other,
        }
    }
    async fn check(&self, email: &str, password: &str) -> Reply {
        let body = Zeroizing::new(
            json!({"email":email.to_ascii_uppercase(),"password":password,
            "target_user_id":self.second,"adopt_display_name":true,"adopt_avatar":false})
            .to_string(),
        );
        bind(&self.b, &self.raw, &body).await
    }
    async fn select(&self) -> Reply {
        send(&self.b.app, &self.raw, &input(&self.b.email)).await
    }
    async fn snapshot(&self) -> String {
        self.b.f.db.query_one(
            "SELECT concat_ws(':',s.xmin::text,u.xmin::text,v.xmin::text,
             (SELECT count(*) FROM public.identity_adoption_decisions WHERE pending_auth_session_id=s.id),
             (SELECT count(*) FROM public.auth_identities WHERE user_id IN ($1,$2)),
             (SELECT count(*) FROM public.user_provider_default_grants WHERE user_id IN ($1,$2)))
             FROM public.pending_auth_sessions s JOIN public.users u ON u.id=$1 JOIN public.users v ON v.id=$2
             WHERE s.session_token=$3 AND s.consumed_at IS NULL",&[&self.b.id,&self.second,&self.token],
        ).await.unwrap().get(0)
    }
    async fn finish(self) {
        clean(self.b, &self.jar).await;
    }
}
#[test]
fn credential_opt_in_is_unavailable_to_runtime_json() {
    let value = json!({"linuxdo_connect":{"local_bind_login_fixture":true}});
    assert!(crate::RuntimeConfig::from_json(value.to_string().as_bytes()).is_err());
    assert!(
        !crate::panel_config()
            .linuxdo_connect
            .local_bind_login_fixture
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn credential_opt_in_requires_the_separate_login_fixture() {
    let mock = Mock::new().await;
    let mut cfg = enabled(&mock);
    assert!(cfg.validate().is_ok());
    cfg.linuxdo_connect.local_login_fixture = false;
    assert!(cfg.validate().is_err());
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn password_precedes_target_then_backend_mode_without_any_write() {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    let selected = p.select().await;
    p.b.set(MODE, "true").await;
    let before = p.snapshot().await;
    let bad = p.check(&p.other, "bad").await;
    let mismatch = p.check(&p.other, PASSWORD).await;
    let trimmed = p.check(&p.b.email, PASSWORD.trim()).await;
    let mode = p.check(&p.b.email, PASSWORD).await;
    p.b.set(MODE, "false").await;
    let accepted = p.check(&p.b.email, PASSWORD).await;
    let same = p.snapshot().await == before;
    let email = p.b.email.clone();
    p.finish().await;
    raw_status(&selected, &email);
    preserved(&bad, 401, BAD);
    preserved(&mismatch, 409, TARGET);
    preserved(&trimmed, 401, BAD);
    preserved(&mode, 403, ADMIN);
    preserved(&accepted, 501, UNSUPPORTED);
    assert!(same);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn inactive_precedes_password_and_soft_deleted_is_missing() {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    let db = &p.b.f.db;
    db.execute(
        "UPDATE public.users SET status='disabled' WHERE id=$1",
        &[&p.second],
    )
    .await
    .unwrap();
    let disabled = p.check(&p.other, "wrong").await;
    db.execute(
        "UPDATE public.users SET deleted_at=now() WHERE id=$1",
        &[&p.second],
    )
    .await
    .unwrap();
    let absent = p.check(&p.other, PASSWORD).await;
    let missing = p
        .check(&format!("{}-77@example.invalid", p.b.f.prefix), PASSWORD)
        .await;
    let outside = p.check("person@example.invalid", PASSWORD).await;
    let real = p.check("person@example.com", PASSWORD).await;
    p.finish().await;
    preserved(&disabled, 403, "USER_NOT_ACTIVE");
    for r in [absent, missing] {
        preserved(&r, 401, BAD);
    }
    for r in [outside, real] {
        preserved(&r, 501, UNSUPPORTED);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn untargeted_admin_and_totp_never_authenticate_via_preflight() {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    p.b.set(MODE, "true").await;
    p.b.f
        .db
        .execute(
            "UPDATE public.users SET role='admin',totp_enabled=true WHERE id=$1",
            &[&p.second],
        )
        .await
        .unwrap();
    let before = p.snapshot().await;
    let bad = p.check(&p.other, "bad").await;
    let regular = p.check(&p.b.email, PASSWORD).await;
    let admin = p.check(&p.other, PASSWORD).await;
    let same = before == p.snapshot().await;
    p.finish().await;
    preserved(&bad, 401, BAD);
    preserved(&regular, 403, ADMIN);
    preserved(&admin, 501, UNSUPPORTED);
    assert!(same);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn compatibility_target_is_not_proof_and_its_version_must_match() {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, true).await;
    let bad = p.check(&p.b.email, "bad").await;
    let mismatch = p.check(&p.other, PASSWORD).await;
    let valid = p.check(&p.b.email, PASSWORD).await;
    p.b.f
        .db
        .execute(
            "UPDATE public.users SET email=email WHERE id=$1",
            &[&p.b.id],
        )
        .await
        .unwrap();
    let stale = p.check(&p.b.email, "bad").await;
    p.finish().await;
    preserved(&bad, 401, BAD);
    preserved(&mismatch, 409, TARGET);
    preserved(&valid, 501, UNSUPPORTED);
    rejected(&stale, 404, MISSING);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn no_lookup_for_foreign_or_stale_receipts() {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    let app = crate::application(enabled(&mock)).unwrap();
    let input = json!({"email":p.b.email,"password":"bad"}).to_string();
    let foreign = submit(&app, PATH, &p.raw, &input).await;
    let current = p.check(&p.b.email, "bad").await;
    p.b.f.db.execute("UPDATE public.pending_auth_sessions SET redirect_to=redirect_to WHERE session_token=$1",&[&p.token]).await.unwrap();
    let stale = p.check(&p.b.email, "bad").await;
    p.finish().await;
    preserved(&foreign, 501, UNSUPPORTED);
    preserved(&current, 401, BAD);
    rejected(&stale, 404, MISSING);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn malformed_hash_is_a_failed_check_but_normalized_ambiguity_is_unavailable() {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    let db = &p.b.f.db;
    db.execute(
        "UPDATE public.users SET password_hash='fixture-not-bcrypt' WHERE id=$1",
        &[&p.second],
    )
    .await
    .unwrap();
    let broken = p.check(&p.other, PASSWORD).await;
    db.execute(
        "UPDATE public.users SET email=$1 WHERE id=$2",
        &[&format!(" {} ", p.b.email.to_ascii_uppercase()), &p.second],
    )
    .await
    .unwrap();
    let duplicate = p.check(&p.b.email, PASSWORD).await;
    p.finish().await;
    preserved(&duplicate, 503, "SERVICE_UNAVAILABLE");
    preserved(&broken, 401, BAD);
}

enum Change {
    Consumed,
    Password,
    Linked,
}
async fn during_read(change: Change) -> Reply {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    let db = &p.b.f.db;
    // Block the final query of identity_by_email, after its repeatable-read
    // snapshot was established. Mutate only the synthetic rows being tested.
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'; LOCK TABLE public.user_allowed_groups IN ACCESS EXCLUSIVE MODE").await.unwrap();
    let (seen, response) = {
        let request = p.check(&p.other, PASSWORD);
        tokio::pin!(request);
        let blocked = async {
            loop {
                let waited:bool=db.query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND relation='public.user_allowed_groups'::regclass
                     AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",&[],
                ).await.unwrap().get(0);
                if waited {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let (seen, early) = tokio::select! {
            result=&mut request=>(false,Some(result)),
            result=timeout(Duration::from_secs(3),blocked)=>(result.is_ok(),None),
        };
        if seen {
            match change {
                Change::Consumed=>db.execute("UPDATE public.pending_auth_sessions SET consumed_at=now() WHERE session_token=$1",&[&p.token]).await,
                Change::Password=>db.execute("UPDATE public.users SET password_hash='fixture-rotated' WHERE id=$1",&[&p.second]).await,
                Change::Linked=>db.execute(
                    "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
                     VALUES($1,'linuxdo','linuxdo','A-1_x')",&[&p.b.id],
                ).await,
            }.unwrap();
        }
        db.batch_execute("COMMIT").await.unwrap();
        (
            seen,
            match early {
                Some(r) => r,
                None => request.await,
            },
        )
    };
    if matches!(change, Change::Linked) {
        db.execute("DELETE FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo' AND provider_subject='A-1_x'",&[&p.b.id]).await.unwrap();
    }
    p.finish().await;
    assert!(seen, "identity snapshot never reached the expected wait");
    response
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_consumption_wins_over_a_correct_password() {
    rejected(&during_read(Change::Consumed).await, 401, CONSUMED);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_password_rotation_invalidates_the_original_verification() {
    preserved(&during_read(Change::Password).await, 401, BAD);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_binding_revokes_an_unlinked_choice() {
    rejected(&during_read(Change::Linked).await, 404, MISSING);
}

#[path = "pending_bind_guards.rs"]
mod guards;

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn adoption_preview_rolls_back_before_returning_unsupported() {
    preview_wait(false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn late_adoption_timeout_rolls_back_before_retry() {
    preview_wait(true).await;
}
async fn preview_wait(expire: bool) {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    let before = p.snapshot().await;
    let db = &p.b.f.db;
    // Block decision writes, not reads. Test both savepoint rollback on
    // success and full transaction rollback on a late lock timeout.
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'; LOCK TABLE public.identity_adoption_decisions IN SHARE MODE").await.unwrap();
    let (seen, reply) = {
        let request = p.check(&p.other, PASSWORD);
        tokio::pin!(request);
        let blocked = async {
            loop {
                let waited: bool = db
                    .query_one(
                        "SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted
                    AND relation='public.identity_adoption_decisions'::regclass
                    AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waited {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let (seen, early) = tokio::select! {
            result=&mut request=>(false,Some(result)),
            waited=timeout(Duration::from_secs(4),blocked)=>(waited.is_ok(),None),
        };
        let early = if seen && expire {
            Some(
                timeout(Duration::from_secs(2), &mut request)
                    .await
                    .expect("bounded decision lock timeout"),
            )
        } else {
            early
        };
        db.batch_execute("ROLLBACK").await.unwrap();
        (
            seen,
            match early {
                Some(r) => r,
                None => request.await,
            },
        )
    };
    let same = before == p.snapshot().await;
    let retry = p.check(&p.other, PASSWORD).await;
    let still_same = before == p.snapshot().await;
    p.finish().await;
    assert!(
        seen,
        "no adoption staging attempted after valid credentials"
    );
    if expire {
        preserved(&reply, 503, "SERVICE_UNAVAILABLE");
    } else {
        preserved(&reply, 501, UNSUPPORTED);
    }

    preserved(&retry, 501, UNSUPPORTED);
    assert!(same && still_same, "preview persisted changes");
}

#[path = "pending_bind_rewards.rs"]
mod reward_waits;

#[path = "pending_bind_http.rs"]
mod bind_http;
