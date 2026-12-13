//! The real server caches and a real PostgreSQL COMMIT. Only delivery is seeded.
use super::*;
use serde_json::json;
use sub2api_store::profile::{LinuxDoFixtureIntent, PendingLinuxDoFixture};
const DSN: &str = "host=127.0.0.1 port=55432 user=postgres dbname=sub2api_rust_panel_test";
const PASSWORD: &str = "  local signup  ";
struct Fixture {
    db: tokio_postgres::Client,
    panel: Panel,
    receipt: LinuxDoFixtureReceipt,
    token: String,
    browser: String,
    email: String,
    code: Zeroizing<String>,
    policy: SettingsValues,
    keys: Vec<i64>,
    fingerprint: String,
}
impl Fixture {
    async fn open() -> Self {
        Self::with_promo(None).await
    }
    async fn with_promo(promo: Option<&str>) -> Self {
        assert_eq!(std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref(), Ok("1"));
        let (db, driver) = tokio_postgres::connect(DSN, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = driver.await;
        });
        let guard = db
            .query_one(
                "SELECT current_database()='sub2api_rust_panel_test' AND current_user='postgres'
            AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
            AND (SELECT count(*) FROM public.schema_migrations)=306, txid_current()::bigint",
                &[],
            )
            .await
            .unwrap();
        assert!(guard.get::<_, bool>(0));
        let n: i64 = guard.get(1);
        let panel = Panel::open(
            &serde_json::from_value(json!({"database_url":DSN,
            "jwt_secret":"server-test-only-synthetic-secret-0123456789","run_mode":"standard"}))
            .unwrap(),
            "UTC",
        )
        .unwrap();
        let keys = db.query(
            "INSERT INTO public.settings(key,value) VALUES
            ('registration_enabled','true'),('email_verify_enabled','true'),('session_binding_enabled','true') RETURNING id",
            &[],
        ).await.unwrap().iter().map(|r|r.get(0)).collect();
        let token = format!("{n:048x}");
        let browser = format!("{n:043x}");
        let email = format!("rust-panel-55-{n}-1@example.invalid");
        let claims = json!({"subject":format!("guard-{n}"),"email":format!("linuxdo-guard-{n}@linuxdo-connect.invalid"),
            "username":"guard","suggested_display_name":"Local","suggested_avatar_url":""});
        let receipt = panel
            .store
            .create_linuxdo_fixture_session(PendingLinuxDoFixture {
                intent: LinuxDoFixtureIntent::Login,
                token: &token,
                browser: &browser,
                claims: &claims,
                redirect: "/usage",
                promo,
            })
            .await
            .unwrap();
        let policy = registration_settings(&panel)
            .unwrap()
            .get_many(REGISTRATION_ADDRESS_SETTINGS)
            .await
            .unwrap();
        let code = panel
            .email_verification
            .delivered_fixture(&email, clock().unwrap());
        let fingerprint = sub2api_auth::session_binding_hash("127.0.0.1", "fixture");
        Self {
            db,
            panel,
            receipt,
            token,
            browser,
            email,
            code,
            policy,
            keys,
            fingerprint,
        }
    }
    async fn submit(&self, password: &str) -> Result<Value, Response> {
        self.submit_with(password, "", "").await
    }
    async fn submit_with(
        &self,
        password: &str,
        affiliate: &str,
        replacement: &str,
    ) -> Result<Value, Response> {
        let raw = Zeroizing::new(
            json!({"email":self.email.to_ascii_uppercase(),"password":password,
            "aff_code":affiliate,"promo_code":replacement,
            "adopt_display_name":true,"adopt_avatar":false,"verify_code":self.code.as_str()})
            .to_string(),
        );
        let input = recipient(raw.as_bytes(), Action::CreateAccount)?;
        let proof = reserve_proof(&self.panel, &input.email, &input.code)?;
        Verified {
            receipt: self.receipt,
            token: &self.token,
            browser: &self.browser,
            email: &input.email,
            creation: input.creation,
            invitation: None,
            quota: None,
            proof,
            policy: &self.policy,
            fingerprint: &self.fingerprint,
        }
        .commit(&self.panel)
        .await
    }
    fn reusable(&self) -> bool {
        reserve_proof(&self.panel, &self.email, &self.code).is_ok()
    }
    async fn persisted(&self) -> (bool, bool) {
        let row = self.db.query_one(
            "SELECT s.consumed_at IS NOT NULL, EXISTS(
            SELECT 1 FROM public.users u JOIN public.auth_identities i ON i.user_id=u.id
            JOIN public.identity_adoption_decisions d ON d.identity_id=i.id
            WHERE i.provider_subject=s.provider_subject AND d.pending_auth_session_id=s.id
            AND u.email=$2 AND u.signup_source='linuxdo' AND u.username='Local' AND d.adopt_display_name
            AND NOT d.adopt_avatar) FROM public.pending_auth_sessions s WHERE s.session_token=$1",
            &[&self.token,&self.email],
        ).await.unwrap();
        (row.get(0), row.get(1))
    }
    async fn clean(mut self) {
        let tx = self.db.transaction().await.unwrap();
        tx.execute(
            "DELETE FROM public.identity_adoption_decisions d USING public.pending_auth_sessions s
            WHERE d.pending_auth_session_id=s.id AND s.session_token=$1 AND s.browser_session_key=$2",
            &[&self.token,&self.browser],
        ).await.unwrap();
        tx.execute(
            "DELETE FROM public.auth_identities i USING public.users u,public.pending_auth_sessions s
            WHERE s.session_token=$1 AND i.provider_subject=s.provider_subject AND i.provider_type='linuxdo'
            AND u.id=i.user_id AND u.email=$2",
            &[&self.token,&self.email],
        ).await.unwrap();
        let removed=tx.execute(
            "DELETE FROM public.pending_auth_sessions WHERE session_token=$1 AND browser_session_key=$2",
            &[&self.token,&self.browser],
        ).await.unwrap();
        assert_eq!(removed, 1);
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
    async fn usable(&self, pair: &Value) -> bool {
        let now = clock().unwrap();
        let Ok(claims) = sub2api_auth::validate_jwt(
            pair["access_token"].as_str().unwrap_or_default(),
            &self.panel.secret,
            now as i64,
        ) else {
            return false;
        };
        let Ok(guard) = self
            .panel
            .auth_state
            .consume(pair["refresh_token"].as_str().unwrap_or_default(), now)
        else {
            return false;
        };
        let Some(row) = self
            .db
            .query_opt(
                "SELECT id,password_hash FROM public.users WHERE email=$1",
                &[&self.email],
            )
            .await
            .unwrap()
        else {
            return false;
        };
        let hash = Zeroizing::new(row.get::<_, String>(1));
        let version = sub2api_auth::derived_token_version(&self.email, &hash, 0);
        claims.user_id == row.get::<_, i64>(0)
            && claims.email == self.email
            && claims.role == "user"
            && claims.sid == guard.session.family
            && claims.bnd == self.fingerprint
            && guard.session.binding == self.fingerprint
            && claims.token_version == version
            && guard.session.token_version == version
            && guard.session.user_id == claims.user_id
            && pair.as_object().is_some_and(|o| o.len() == 4)
            && pair["expires_in"] == 86400
            && pair["token_type"] == "Bearer"
            && self
                .panel
                .passwords
                .verify(PASSWORD.as_bytes(), &hash)
                .await
                .unwrap_or(false)
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn competing_signups_publish_one_usable_pair_and_consume_proof() {
    let f = Fixture::open().await;
    let (first, second) = tokio::join!(f.submit(PASSWORD), f.submit(PASSWORD));
    let winners = usize::from(first.is_ok()) + usize::from(second.is_ok());
    let good = match first.or(second) {
        Ok(pair) => f.usable(&pair).await,
        Err(_) => false,
    };
    let state = f.persisted().await;
    let reusable = f.reusable();
    f.clean().await;
    assert_eq!(winners, 1);
    assert!(good);
    assert_eq!(state, (true, true));
    assert!(!reusable);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn overlong_password_does_not_spend_proof_and_exact_limit_can_retry() {
    let f = Fixture::open().await;
    let error = f.submit(&"x".repeat(73)).await.err().map(|e| e.status());
    let before = f.persisted().await;
    let reusable = f.reusable();
    let retry = f.submit(&"x".repeat(72)).await;
    let after = f.persisted().await;
    f.clean().await;
    assert_eq!(error, Some(StatusCode::BAD_REQUEST));
    assert!(reusable);
    assert_eq!(before, (false, false));
    assert!(retry.is_ok());
    assert_eq!(after, (true, true));
}

#[test]
fn submission_retains_untrimmed_strings_and_independent_nullable_choices() {
    let parsed = recipient(
        br#"{"email":"A@example.invalid","PASSWORD":"  abcdef ","password":null,
        "aff_code":" a-1 ","AFF_CODE":null,"adopt_display_name":true,"Adopt_Display_Name":null,
        "adopt_avatar":true}"#,
        Action::CreateAccount,
    )
    .unwrap();
    assert!(parsed.creation.password.as_str() == "  abcdef ");
    assert!(parsed.creation.affiliate.as_str() == " a-1 ");
    assert!(!parsed.creation.choice.adopt_name && parsed.creation.choice.adopt_avatar);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn full_refresh_cache_rolls_back_and_freeing_one_slot_allows_retry() {
    let f = Fixture::open().await;
    let state = &f.panel.auth_state;
    let now = clock().unwrap();
    let mut held: Vec<_> = (1..=crate::refresh::MAX_SESSIONS)
        .map(|id| {
            state
                .reserve_login(i64::MAX - id as i64, 0, "", now)
                .unwrap()
                .1
        })
        .collect();
    let rejected = f.submit(PASSWORD).await.err().map(|e| e.status());
    let before = f.persisted().await;
    let reusable = f.reusable();
    drop(held.pop());
    let succeeded = f.submit(PASSWORD).await.is_ok();
    drop(held);
    let slots = state.fixture_slots();
    let after = f.persisted().await;
    f.clean().await;
    assert_eq!(rejected, Some(StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(before, (false, false));
    assert!(reusable && succeeded);
    assert_eq!(slots, (1, 0));
    assert_eq!(after, (true, true));
}

async fn while_prepared(expire: bool) {
    use tokio::time::{Duration, sleep, timeout};
    let f = Fixture::open().await;
    f.db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    f.db.query_one(
        "SELECT id FROM public.settings WHERE key='registration_enabled' AND id=ANY($1) FOR UPDATE",
        &[&f.keys],
    )
    .await
    .unwrap();
    let (observed, private, rejected) = {
        let request = f.submit(PASSWORD);
        tokio::pin!(request);
        let wait = async {
            loop {
                if f.panel.auth_state.fixture_slots() == (1, 1) {
                    return;
                }
                sleep(Duration::from_millis(4)).await;
            }
        };
        let observed = tokio::select! {
            _=&mut request=>false,
            result=timeout(Duration::from_secs(5),wait)=>result.is_ok(),
        };
        let private = observed && !f.reusable() && f.persisted().await == (false, false);
        let rejected = if expire && observed {
            f.panel.email_verification.expire_held_fixture(&f.email);
            f.db.batch_execute("ROLLBACK").await.unwrap();
            request.await.is_err()
        } else {
            false
        };
        (observed, private, rejected)
    };
    if !expire || !observed {
        f.db.batch_execute("ROLLBACK").await.unwrap();
    }
    let slots = f.panel.auth_state.fixture_slots();
    let before = f.persisted().await;
    let reusable = f.reusable();
    let retried = !expire && observed && f.submit(PASSWORD).await.is_ok();
    f.clean().await;
    assert!(observed && private);
    assert_eq!(slots, (0, 0));
    assert_eq!(before, (false, false));
    if expire {
        assert!(rejected && !reusable);
    } else {
        assert!(reusable && retried);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancelling_while_prepared_releases_both_reservations() {
    while_prepared(false).await;
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn proof_expiring_during_final_lock_wait_rolls_back_without_publication() {
    while_prepared(true).await;
}

#[path = "pending_reward_tests.rs"]
mod rewards;
