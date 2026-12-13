//! Exchange preflight is read-only. No eligible fixture signs in at this stage.
use super::confirmation::{cleared, post};
use super::*;
const MODE: &str = "backend_mode_enabled";
const CHOICE: &str = r#"{"adopt_display_name":true,"adopt_avatar":false,"role":"admin"}"#;

struct Login {
    b: Binding,
    raw: String,
    token: String,
    browser: String,
}
impl Login {
    async fn new(mock: &Mock, role: &str, status: &str) -> Self {
        let (b, jar, q) = login_start(mock, true).await;
        b.f.db
            .execute(
                "UPDATE public.users SET role=$2,status=$3 WHERE id=$1",
                &[&b.id, &role, &status],
            )
            .await
            .unwrap();
        link(&b).await;
        let result = callback(&b, &q, &jar, true).await;
        let token = issued(&result, true);
        let browser = jar[BROWSER].clone();
        let raw = format!(
            "{SESSION}={}; {BROWSER}={}",
            B64.encode(&token),
            B64.encode(&browser)
        );
        Self {
            b,
            token,
            browser,
            raw,
        }
    }
    async fn exchange(&self, body: &str) -> Reply {
        post(&self.b.app, &self.raw, body).await
    }
    async fn change(&self, query: &str) {
        assert_eq!(self.b.f.db.execute(query, &[&self.b.id]).await.unwrap(), 1);
    }
    async fn finish(self) {
        let clean:bool=self.b.f.db.query_one("SELECT NOT EXISTS(SELECT 1 FROM public.pending_auth_sessions s
            LEFT JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
            WHERE s.target_user_id=$1 AND (s.consumed_at IS NOT NULL OR d.id IS NOT NULL))
            AND NOT EXISTS(SELECT 1 FROM public.user_provider_default_grants WHERE user_id=$1 AND provider_type='linuxdo')",
            &[&self.b.id]).await.unwrap().get(0);
        finish(self.b).await;
        assert!(clean);
    }
}
fn error(r: &Reply, status: u16, reason: &str, message: &str) {
    rejected(r, status, Some(reason), message);
    assert_eq!(r.headers["cache-control"], "no-store");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v == json!({"code":status,"reason":reason,"message":message}));
    if status == 501 {
        assert!(!r.headers.contains_key(SET_COOKIE));
    } else {
        cleared(r);
    }
}
fn stale(r: &Reply) {
    error(
        r,
        404,
        "PENDING_AUTH_SESSION_NOT_FOUND",
        "pending auth session not found",
    );
}
fn not_issued(r: &Reply) {
    error(
        r,
        501,
        "PENDING_AUTH_COMPLETION_UNSUPPORTED",
        "pending OAuth completion is not yet supported",
    );
}
fn admin_only(r: &Reply) {
    error(
        r,
        403,
        "BACKEND_MODE_ADMIN_ONLY",
        "Backend mode is active. Only admin login is allowed.",
    );
}
fn inactive(r: &Reply) {
    error(r, 403, "USER_NOT_ACTIVE", "user is not active");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn backend_mode_is_read_at_exchange_and_only_the_issuer_knows_the_login() {
    let mock = Mock::new().await;
    let login = Login::new(&mock, "user", "active").await;
    let other = crate::application(config(&mock)).unwrap();
    let before = login.exchange("{}").await;
    login.b.set(MODE, "true").await;
    let foreign = post(&other, &login.raw, CHOICE).await;
    let (plain, choice) = tokio::join!(login.exchange("{}"), login.exchange(CHOICE));
    let wrong = format!(
        "{SESSION}={}; {BROWSER}={}",
        B64.encode(&login.token),
        B64.encode("wrong")
    );
    let mismatch = post(&login.b.app, &wrong, "{}").await;
    login.b.set(MODE, "TRUE").await;
    let exact = login.exchange("{}").await;
    login.finish().await;
    for r in [before, foreign, exact] {
        not_issued(&r);
    }
    for r in [plain, choice] {
        admin_only(&r);
    }
    error(
        &mismatch,
        401,
        "PENDING_AUTH_BROWSER_MISMATCH",
        "pending auth completion code does not match this browser session",
    );
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn active_admin_is_exempt_but_a_demotion_is_immediate() {
    let mock = Mock::new().await;
    let login = Login::new(&mock, "admin", "active").await;
    login.b.set(MODE, "true").await;
    let admin = login.exchange("{}").await;
    login
        .change("UPDATE public.users SET role='user' WHERE id=$1")
        .await;
    let demoted = login.exchange(CHOICE).await;
    login.finish().await;
    not_issued(&admin);
    admin_only(&demoted);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn exact_status_at_completion_differs_from_callback_normalization() {
    let mock = Mock::new().await;
    let login = Login::new(&mock, "user", "  AcTiVe  ").await;
    login.b.set(MODE, "true").await;
    let padded = login.exchange("{}").await;
    login
        .change("UPDATE public.users SET status='disabled' WHERE id=$1")
        .await;
    let disabled = login.exchange(CHOICE).await;
    login
        .change("UPDATE public.users SET deleted_at=now() WHERE id=$1")
        .await;
    let deleted = login.exchange("{}").await;
    login.finish().await;
    inactive(&padded);
    inactive(&disabled);
    error(&deleted, 404, "USER_NOT_FOUND", "user not found");
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_changed_user_or_replaced_identity_is_not_the_original_login() {
    let mock = Mock::new().await;
    for sql in [
        "UPDATE public.users SET username='changed' WHERE id=$1",
        "UPDATE public.auth_identities SET metadata='{}' WHERE user_id=$1 AND provider_type='linuxdo'",
        "DELETE FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo'",
    ] {
        let login = Login::new(&mock, "user", "active").await;
        login.change(sql).await;
        let result = login.exchange(CHOICE).await;
        if sql.starts_with("DELETE") {
            link(&login.b).await;
        }
        let retry = login.exchange("{}").await;
        login.finish().await;
        stale(&result);
        stale(&retry);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn modified_pending_row_never_becomes_a_binding_prompt() {
    let mock = Mock::new().await;
    let login = Login::new(&mock, "user", "active").await;
    login
        .change(
            "UPDATE public.pending_auth_sessions SET intent='bind_current_user',
        resolved_email=upstream_identity_claims->>'email' WHERE target_user_id=$1",
        )
        .await;
    let empty = login.exchange("{}").await;
    let explicit = login.exchange(CHOICE).await;
    login.finish().await;
    stale(&empty);
    stale(&explicit);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn new_flow_or_deadline_never_reuses_the_login_snapshot() {
    let mock = Mock::new().await;
    let login = Login::new(&mock, "user", "active").await;
    login.b.set(MODE, "true").await;
    login.change("UPDATE public.pending_auth_sessions SET local_flow_state='{\"completion_response\":{\"step\":\"email_completion\"}}' WHERE target_user_id=$1").await;
    let step = login.exchange("{}").await;
    login.change("UPDATE public.pending_auth_sessions SET completion_code_expires_at=now()-interval '1 minute' WHERE target_user_id=$1").await;
    let expired_code = login.exchange(CHOICE).await;
    login.change("UPDATE public.pending_auth_sessions SET expires_at=now()-interval '1 minute',completion_code_expires_at=NULL WHERE target_user_id=$1").await;
    let expired = login.exchange("{}").await;
    login.finish().await;
    for r in [expired_code, expired] {
        error(
            &r,
            401,
            "PENDING_AUTH_SESSION_EXPIRED",
            "pending auth session has expired",
        );
    }
    stale(&step);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn large_mode_setting_fails_closed_without_retaining_a_stale_denial() {
    let mock = Mock::new().await;
    let login = Login::new(&mock, "user", "active").await;
    login.b.set(MODE, &"x".repeat(16385)).await;
    let oversized = login.exchange("{}").await;
    login.b.set(MODE, "false").await;
    let recovered = login.exchange("{}").await;
    login.finish().await;
    error(
        &oversized,
        503,
        "SERVICE_UNAVAILABLE",
        "service temporarily unavailable",
    );
    not_issued(&recovered);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn preflight_is_nonlocking_and_logout_wins_after_commit() {
    let mock = Mock::new().await;
    let login = Login::new(&mock, "user", "active").await;
    login.b.set(MODE, "true").await;
    let db = &login.b.f.db;
    db.batch_execute("BEGIN").await.unwrap();
    db.query_one("SELECT s.id FROM public.pending_auth_sessions s JOIN public.users u ON s.target_user_id=u.id
                  JOIN public.auth_identities i ON i.user_id=u.id AND i.provider_type='linuxdo'
                  WHERE u.id=$1 FOR UPDATE OF s,u,i",&[&login.b.id]).await.unwrap();
    let waiting = timeout(Duration::from_secs(2), login.exchange("{}")).await;
    db.batch_execute("ROLLBACK").await.unwrap();
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let (logout, racing) = tokio::join!(
        store.consume_pending_logout(&login.token, &login.browser),
        login.exchange(CHOICE)
    );
    let later = login.exchange("{}").await;
    finish(login.b).await;
    assert!(logout.unwrap());
    admin_only(&waiting.expect("preflight waited on row locks"));
    let consumed = |r: &Reply| {
        error(
            r,
            401,
            "PENDING_AUTH_SESSION_CONSUMED",
            "pending auth session has already been used",
        )
    };
    if racing.status == StatusCode::UNAUTHORIZED {
        consumed(&racing);
    } else {
        admin_only(&racing);
    }
    consumed(&later);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn only_an_unchanged_login_is_eligible_in_the_store() {
    use sub2api_store::profile::{LinuxDoFixtureIntent, PendingExchange, PendingLinuxDoFixture};
    let mock = Mock::new().await;
    let (b, jar, _) = login_start(&mock, true).await;
    link(&b).await;
    let store = crate::LocalStore::new_local(crate::pg(), crate::StoreLimits::default()).unwrap();
    let mut claims = fixture_claims();
    claims["subject"] = json!("A-1_x");
    claims["email"] = json!("linuxdo-A-1_x@linuxdo-connect.invalid");
    let login = token_for(&b, "login");
    let bind = token_for(&b, "bind");
    let create = async |intent, token: &str, browser: &str| {
        store
            .create_linuxdo_fixture_session(PendingLinuxDoFixture {
                intent,
                token,
                browser,
                claims: &claims,
                redirect: "/usage",
                promo: None,
            })
            .await
            .unwrap()
    };
    let receipt = create(LinuxDoFixtureIntent::Login, &login, &jar[BROWSER]).await;
    let binding = create(LinuxDoFixtureIntent::Bind(b.id), &bind, &jar[STATE]).await;
    let check = async |r, t: &str, key: &str| store.inspect_linuxdo_login(r, t, key).await.unwrap();
    let allowed = check(receipt, &login, &jar[BROWSER]).await;
    let wrong_receipt = check(binding, &bind, &jar[STATE]).await;
    let wrong_token = check(receipt, &bind, &jar[STATE]).await;
    let wrong_browser = check(receipt, &login, &jar[STATE]).await;
    let saved = rows(&b).await;
    finish(b).await;
    assert_eq!(saved.len(), 2);
    assert!(matches!(allowed, PendingExchange::LoginEligible));
    assert!(matches!(wrong_receipt, PendingExchange::Unsupported));
    assert!(matches!(wrong_token, PendingExchange::NotFound));
    assert!(matches!(wrong_browser, PendingExchange::BrowserMismatch));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_ownership_is_not_repaired_by_a_profile_choice() {
    let mock = Mock::new().await;
    let mut login = Login::new(&mock, "user", "active").await;
    let (other, _, _) = login.b.f.user("user").await;
    login.b.f.db.execute("UPDATE public.auth_identities SET user_id=$2 WHERE user_id=$1 AND provider_type='linuxdo'",&[&login.b.id,&other]).await.unwrap();
    let r = login.exchange(CHOICE).await;
    let still_other:bool=login.b.f.db.query_one("SELECT user_id=$1 AND verified_at IS NULL AND metadata='{\"keep\":true}'
        FROM public.auth_identities WHERE provider_type='linuxdo' AND provider_key='linuxdo' AND provider_subject='A-1_x'",&[&other]).await.unwrap().get(0);
    login.finish().await;
    stale(&r);
    assert!(still_other);
}
