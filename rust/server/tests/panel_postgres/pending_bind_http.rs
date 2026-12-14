//! Real mock callback, password verification, atomic binding and session publication.
use super::*;
fn completion(mock: &Mock) -> crate::RuntimeConfig {
    let mut cfg = enabled(mock);
    cfg.linuxdo_connect.local_bind_completion_fixture = true;
    cfg
}
async fn start(mock: &Mock, compat: bool) -> Probe {
    let p = Probe::configured(completion(mock), compat).await;
    p.b.set("auth_source_default_linuxdo_grant_on_first_bind", "true")
        .await;
    p.b.set("session_binding_enabled", "true").await;
    p
}
async fn clean_bound(p: Probe) {
    p.b.f
        .db
        .execute(
            "DELETE FROM public.identity_adoption_decisions d USING public.pending_auth_sessions s
        WHERE d.pending_auth_session_id=s.id AND s.session_token=$1 AND s.browser_session_key=$2",
            &[&p.token, &p.jar[BROWSER]],
        )
        .await
        .unwrap();
    p.finish().await;
}
async fn saved(p: &Probe, owner: i64) -> bool {
    p.b.f.db.query_one("SELECT EXISTS(SELECT FROM public.pending_auth_sessions s JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
        JOIN public.auth_identities i ON i.id=d.identity_id AND i.provider_subject=s.provider_subject AND i.provider_type='linuxdo'
        JOIN public.users u ON u.id=i.user_id JOIN public.user_provider_default_grants g ON g.user_id=u.id AND g.provider_type='linuxdo' AND g.grant_reason='first_bind'
        WHERE s.session_token=$1 AND s.consumed_at IS NOT NULL AND u.id=$2 AND u.last_login_at IS NOT NULL AND u.username='linuxdo_A-1_x'
        AND d.adopt_display_name AND NOT d.adopt_avatar)",&[&p.token,&owner]).await.unwrap().get(0)
}
async fn usable(p: &Probe, r: &Reply, id: i64) -> bool {
    let pair = data(r);
    let Some(t) = pair["access_token"].as_str() else {
        return false;
    };
    let me =
        crate::router_json_request(p.b.app.clone(), "GET", "/api/v1/auth/me", t, json!({})).await;
    let rotate = crate::router_json_request(
        p.b.app.clone(),
        "POST",
        "/api/v1/auth/refresh",
        "",
        json!({"refresh_token":pair["refresh_token"]}),
    )
    .await;
    me.0 == StatusCode::OK
        && me.1["data"]["id"] == id
        && rotate.0 == StatusCode::OK
        && rotate.1["data"]["refresh_token"].is_string()
        && rotate.1["data"]["refresh_token"] != pair["refresh_token"]
}
fn pair(r: &Reply) {
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(!r.headers.contains_key(LOCATION));
    cleared(r);
    let v = data(r);
    assert!(v.as_object().is_some_and(|m| m.len() == 4));
    assert!(
        v["access_token"].is_string()
            && v["refresh_token"].is_string()
            && v["expires_in"] == 86400
            && v["token_type"] == "Bearer"
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn separate_opt_in_cannot_be_deserialized_or_skip_preflight() {
    let mock = Mock::new().await;
    let mut cfg = completion(&mock);
    assert!(cfg.validate().is_ok());
    assert!(!enabled(&mock).linuxdo_connect.local_bind_completion_fixture);
    assert!(
        crate::RuntimeConfig::from_json(
            br#"{"linuxdo_connect":{"local_bind_completion_fixture":true}}"#
        )
        .is_err()
    );
    cfg.linuxdo_connect.local_bind_login_fixture = false;
    assert!(cfg.validate().is_err());
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn password_owner_wins_over_client_target_and_consumes_once() {
    let mock = Mock::new().await;
    let p = start(&mock, false).await;
    let r = p.check(&p.b.email, PASSWORD).await;
    let ok = usable(&p, &r, p.b.id).await;
    let persisted = saved(&p, p.b.id).await;
    let replay = p.check(&p.b.email, PASSWORD).await;
    clean_bound(p).await;
    pair(&r);
    assert!(ok && persisted);
    rejected(&replay, 401, CONSUMED);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn selected_choice_denies_wrong_password_and_wrong_owner_then_succeeds() {
    let mock = Mock::new().await;
    let p = start(&mock, false).await;
    let selected = p.select().await;
    let before = p.snapshot().await;
    let bad = p.check(&p.other, "no").await;
    let mismatch = p.check(&p.other, PASSWORD).await;
    let same = before == p.snapshot().await;
    let r = p.check(&p.b.email, PASSWORD).await;
    let persisted = saved(&p, p.b.id).await;
    clean_bound(p).await;
    assert_eq!(selected.status, StatusCode::OK);
    preserved(&bad, 401, BAD);
    preserved(&mismatch, 409, TARGET);
    assert!(same);
    pair(&r);
    assert!(persisted);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn parallel_submitters_publish_only_one_pair() {
    let mock = Mock::new().await;
    let p = start(&mock, false).await;
    let (a, b) = tokio::join!(p.check(&p.other, PASSWORD), p.check(&p.other, PASSWORD));
    let (win, lose) = if a.status == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    let ok = usable(&p, &win, p.second).await;
    let persisted = saved(&p, p.second).await;
    clean_bound(p).await;
    pair(&win);
    assert!(ok && persisted);
    rejected(&lose, 401, CONSUMED);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn admin_and_enrollment_still_gate_completion() {
    let mock = Mock::new().await;
    let p = start(&mock, false).await;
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
    let blocked = p.check(&p.b.email, PASSWORD).await;
    let factor = p.check(&p.other, PASSWORD).await;
    let same = before == p.snapshot().await;
    clean_bound(p).await;
    preserved(&blocked, 403, ADMIN);
    preserved(&factor, 501, UNSUPPORTED);
    assert!(same);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn failed_subscription_does_not_consume_compatibility_choice() {
    let mock = Mock::new().await;
    let p = start(&mock, true).await;
    let key = "auth_source_default_linuxdo_subscriptions";
    p.b.set(
        key,
        &json!([{"group_id":i64::MAX,"validity_days":1}]).to_string(),
    )
    .await;
    let before = p.snapshot().await;
    let fail = p.check(&p.b.email, PASSWORD).await;
    let same = before == p.snapshot().await;
    p.b.set(key, "[]").await;
    let retry = p.check(&p.b.email, PASSWORD).await;
    clean_bound(p).await;
    preserved(&fail, 503, "SERVICE_UNAVAILABLE");
    assert!(same);
    pair(&retry);
}

// Go AES-256-GCM fixture for the RFC 6238 secret in crate::synthetic_totp_code.
const FACTOR_SECRET: &str =
    "AAAAAAAAAAAAAAAAs/elvRvCx7HeFnhbYMT/AJa7vDZ/ZOnti2Hdqc9BUWS0cfOsgFDYJQQpj1fQiHvk";

async fn with_factor(mock: &Mock, check: impl AsyncFnOnce(&Probe)) {
    use futures_util::FutureExt;
    use std::panic::AssertUnwindSafe;
    let mut cfg = completion(mock);
    cfg.panel.as_mut().unwrap().totp_encryption_key = Some("42".repeat(32));
    let p = Probe::configured(cfg, false).await;
    let outcome = AssertUnwindSafe(async {
        p.b.set("auth_source_default_linuxdo_grant_on_first_bind", "true")
            .await;
        p.b.set("session_binding_enabled", "true").await;
        p.b.set("totp_enabled", "true").await;
        enroll(&p, FACTOR_SECRET).await;
        check(&p).await;
    })
    .catch_unwind()
    .await;
    clean_bound(p).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

async fn enroll(p: &Probe, encrypted: &str) {
    let n =
        p.b.f
            .db
            .execute(
                "UPDATE public.users SET totp_enabled=true,totp_secret_encrypted=$2 WHERE id=$1",
                &[&p.b.id, &encrypted],
            )
            .await
            .unwrap();
    assert_eq!(n, 1);
}

async fn challenge(p: &Probe) -> (Zeroizing<String>, Zeroizing<String>) {
    let reply = p.check(&p.b.email, PASSWORD).await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "bind-login must issue a 2FA challenge"
    );
    assert_eq!(reply.headers["cache-control"], "no-store");
    // Browsers do not send /auth/oauth cookies to /auth/login/2fa. Only a
    // scoped random continuation, never the original pair, may cross paths.
    assert!(!reply.headers.contains_key(LOCATION));
    assert_eq!(reply.headers.get_all(SET_COOKIE).iter().count(), 1);
    let header = &reply.headers[SET_COOKIE];
    assert!(header.is_sensitive());
    let (cookie, flags) = header.to_str().unwrap().split_once(';').unwrap();
    assert_eq!(
        flags,
        " Path=/api/v1/auth/login/2fa; Max-Age=300; HttpOnly; Secure; SameSite=Strict"
    );
    assert!(
        cookie
            .strip_prefix("oauth_bind_factor=")
            .is_some_and(|proof| proof.len() == 64 && proof.bytes().all(|b| b.is_ascii_hexdigit()))
    );
    let envelope = data(&reply);
    let temp = envelope["data"]["temp_token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .expect("missing 2FA challenge");
    let (local, domain) = p.b.email.split_once('@').unwrap();
    let masked = format!("{}***{}@{domain}", &local[..1], &local[local.len() - 1..]);
    // auth_oauth_pending_flow.go returns response.Success(TotpLoginResponse),
    // not a raw OAuth pair or a pending status. Never dump tokens on failure.
    assert!(
        envelope
            == json!({"code":0,"message":"success","data":{
                "requires_2fa":true,"temp_token":temp,"user_email_masked":masked
            }})
    );
    (
        Zeroizing::new(temp.to_owned()),
        Zeroizing::new(cookie.to_owned()),
    )
}

async fn second_factor(p: &Probe, cookies: &str, temp: &str, code: &str) -> Reply {
    let body = Zeroizing::new(json!({"temp_token":temp,"totp_code":code}).to_string());
    submit(&p.b.app, "/api/v1/auth/login/2fa", cookies, &body).await
}

fn expired_challenge(r: &Reply) {
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(data(r) == json!({"code":400,"message":"Invalid or expired 2FA session"}));
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn pending_bind_totp_retries_then_adopts_once_and_refreshes() {
    let mock = Mock::new().await;
    with_factor(&mock, async |p| {
        let (temp,cookie) = challenge(p).await;
        let before = p.snapshot().await;
        let bad = second_factor(p, &cookie, &temp, "xxxxxx").await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
        assert!(data(&bad)["reason"] == "TOTP_INVALID_CODE" && data(&bad).get("data").is_none());
        assert!(!bad.headers.contains_key(SET_COOKIE));
        assert!(before == p.snapshot().await);
        let mut ok = second_factor(p, &cookie, &temp, &crate::synthetic_totp_code()).await;
        assert_eq!(ok.status, StatusCode::OK);
        let headers:Vec<_>=ok.headers.get_all(SET_COOKIE).iter().cloned().collect();
        assert_eq!(headers.len(),3);
        assert!(headers[2].is_sensitive() && headers[2]=="oauth_bind_factor=; Path=/api/v1/auth/login/2fa; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
        ok.headers.remove(SET_COOKIE);
        for h in headers.into_iter().take(2){ok.headers.append(SET_COOKIE,h);}
        cleared(&ok);
        let envelope = data(&ok);
        let v = &envelope["data"];
        // Login2FA ends in respondWithTokenPair: unlike direct bind-login, the
        // envelope includes the freshly reloaded user with adopted display name.
        assert!(envelope["code"] == 0 && envelope["message"] == "success");
        assert!(v.as_object().is_some_and(|m| m.len() == 5));
        assert!(v["user"]["id"] == p.b.id && v["user"]["username"] == "linuxdo_A-1_x");
        assert!(v["access_token"].is_string() && v["refresh_token"].is_string());
        assert!(v["expires_in"] == 86400 && v["token_type"] == "Bearer");
        assert!(saved(p, p.b.id).await);
        expired_challenge(&second_factor(p, &cookie, &temp, &crate::synthetic_totp_code()).await);
        ok.body = serde_json::to_vec(v).unwrap();
        assert!(usable(p, &ok, p.b.id).await);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn pending_bind_totp_cannot_fall_back_to_login_without_matching_cookies() {
    let mock = Mock::new().await;
    with_factor(&mock, async |p| {
        let session = format!("{SESSION}={}", B64.encode(&p.token));
        let browser = format!("{BROWSER}={}", B64.encode(&p.jar[BROWSER]));
        let foreign = B64.encode("wrong-browser-for-this-pending-session");
        for raw in [
            String::new(),
            session.clone(),
            browser.clone(),
            format!("{session}; {BROWSER}={foreign}"),
            format!("{SESSION}={foreign}; {browser}"),
        ] {
            let (temp, _cookie) = challenge(p).await;
            let before = p.snapshot().await;
            let denied = second_factor(p, &raw, &temp, &crate::synthetic_totp_code()).await;
            let v = data(&denied);
            match denied.status {
                StatusCode::BAD_REQUEST => expired_challenge(&denied),
                StatusCode::UNAUTHORIZED => assert!(v["reason"] == MISMATCH),
                StatusCode::NOT_FOUND => assert!(v["reason"] == MISSING),
                status => panic!("expected pending browser or challenge rejection, got {status}"),
            }
            assert!(
                v.get("data").is_none()
                    && v.get("access_token").is_none()
                    && v.get("refresh_token").is_none()
            );
            assert!(before == p.snapshot().await);
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn pending_bind_totp_rotation_invalidates_password_proof_even_with_current_code() {
    use ring::aead;
    let mock = Mock::new().await;
    with_factor(&mock, async |p| {
        // Start with a different valid synthetic enrollment. Rotate to the RFC
        // fixture so the submitted code is valid for the *current* secret.
        let key =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &[0x42; 32]).unwrap());
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).unwrap();
        let mut sealed = b"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".to_vec();
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut sealed,
        )
        .unwrap();
        let previous =
            base64::engine::general_purpose::STANDARD.encode([nonce.as_slice(), &sealed].concat());
        enroll(p, &previous).await;
        let (temp, cookie) = challenge(p).await;
        enroll(p, FACTOR_SECRET).await;
        let before = p.snapshot().await;
        let denied = second_factor(p, &cookie, &temp, &crate::synthetic_totp_code()).await;
        expired_challenge(&denied);
        assert!(before == p.snapshot().await);
    })
    .await;
}
