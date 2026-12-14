//! In-process HTTP + disposable PostgreSQL. Synthetic platform authenticator;
//! no external service, browser, real credentials, or test-only verifier.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ciborium::Value as Cbor;
use futures_util::FutureExt;
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::panic::AssertUnwindSafe;

const CREATE: &str = "/api/v1/user/passkeys/register/begin";
const REGISTER: &str = "/api/v1/user/passkeys/register/finish";
const GET: &str = "/api/v1/auth/passkey/login/begin";
const LOGIN: &str = "/api/v1/auth/passkey/login/finish";
const RP: &str = "example.invalid";
const ORIGIN: &str = "https://panel.example.invalid";
const OTHER_ORIGIN: &str = "https://other.example.invalid";
const PASSWORD: &str = "  synthetic-ceremony-password  ";
const VERIFY: &str = "PASSKEY_VERIFICATION_FAILED";
const SESSION: &str = "PASSKEY_SESSION_INVALID";
const SWITCH: &str = "passkey_enabled";
const SETTINGS: &[(&str, &str)] = &[
    (SWITCH, "false"),
    ("backend_mode_enabled", "false"),
    ("session_binding_enabled", "false"),
    ("totp_enabled", "true"),
    ("turnstile_enabled", "false"),
    ("tencent_captcha_enabled", "false"),
    ("aliyun_captcha_enabled", "false"),
];

fn cbor(value: Cbor) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&value, &mut buf).unwrap();
    buf
}

fn es256() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap()
}

struct Device {
    id: [u8; 32],
    key: EcdsaKeyPair,
}

impl Device {
    fn new() -> Self {
        let mut id = [0; 32];
        getrandom::fill(&mut id).unwrap();
        Self { id, key: es256() }
    }

    fn client(begin: &Value, kind: &str, origin: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type":kind, "challenge":begin["options"]["publicKey"]["challenge"],
            "origin":origin, "crossOrigin":false
        }))
        .unwrap()
    }

    fn auth_data(flags: u8, count: u32) -> Vec<u8> {
        let mut data = Sha256::digest(RP.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&count.to_be_bytes());
        data
    }

    fn registration(&self, begin: &Value, origin: &str) -> Value {
        let public = self.key.public_key().as_ref();
        assert_eq!(public.len(), 65);
        assert_eq!(public[0], 4);
        // COSE EC2, ES256, P-256, X, Y. No private material leaves the device.
        let cose = cbor(Cbor::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), Cbor::Bytes(public[1..33].to_vec())),
            ((-3).into(), Cbor::Bytes(public[33..].to_vec())),
        ]));
        let mut auth = Self::auth_data(0x45, 0); // UP, UV, attested credential data
        auth.extend_from_slice(&[0; 16]); // anonymized AAGUID for fmt=none
        auth.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&self.id);
        auth.extend_from_slice(&cose);
        let attestation = cbor(Cbor::Map(vec![
            ("fmt".into(), "none".into()),
            ("attStmt".into(), Cbor::Map(vec![])),
            ("authData".into(), Cbor::Bytes(auth)),
        ]));
        let id = B64.encode(self.id);
        json!({"session_token":begin["session_token"],"name":"  Test device  ","credential":{
            "id":id,"rawId":id,"type":"public-key","authenticatorAttachment":"platform",
            "clientExtensionResults":{"credProps":{"rk":true}},"response":{
                "clientDataJSON":B64.encode(Self::client(begin,"webauthn.create",origin)),
                "attestationObject":B64.encode(attestation),"transports":["internal"]
            }
        }})
    }

    fn assertion(
        &self,
        begin: &Value,
        handle: &str,
        origin: &str,
        flags: u8,
        signer: &EcdsaKeyPair,
    ) -> Value {
        let client = Self::client(begin, "webauthn.get", origin);
        let auth = Self::auth_data(flags, 1);
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let signature = signer.sign(&SystemRandom::new(), &signed).unwrap();
        let id = B64.encode(self.id);
        json!({"session_token":begin["session_token"],"credential":{
            "id":id,"rawId":id,"type":"public-key","authenticatorAttachment":"platform",
            "clientExtensionResults":{},"response":{
                "clientDataJSON":B64.encode(client),"authenticatorData":B64.encode(auth),
                "signature":B64.encode(signature.as_ref()),"userHandle":handle
            }
        }})
    }
}

fn app() -> axum::Router {
    let mut cfg = panel_config();
    let panel = cfg.panel.as_mut().unwrap();
    panel.webauthn_enabled = true;
    panel.webauthn_rp_id = RP.to_owned();
    panel.webauthn_origins = vec![ORIGIN.to_owned()];
    application(cfg).unwrap()
}

async fn post(app: &axum::Router, path: &str, jwt: &str, body: Value) -> (StatusCode, Value) {
    router_json_request(app.clone(), "POST", path, jwt, body).await
}

fn success((status, mut envelope): (StatusCode, Value)) -> Value {
    assert_eq!(status, StatusCode::OK);
    assert!(envelope["code"] == 0 && envelope["message"] == "success");
    envelope["data"].take()
}

fn rejected((status, envelope): (StatusCode, Value), code: u16, reason: &str) {
    assert_eq!(status.as_u16(), code, "expected {reason}");
    assert!(
        envelope["code"] == code && envelope["reason"] == reason,
        "expected {reason}"
    );
    assert!(envelope.get("data").is_none());
}

async fn begin(app: &axum::Router, jwt: &str) -> Value {
    let result = if jwt.is_empty() {
        // Vue posts an empty body when no CAPTCHA proof is required.
        panel_router_request(app.clone(), axum::http::Method::POST, GET, "", "").await
    } else {
        post(app, CREATE, jwt, json!({"password":PASSWORD})).await
    };
    let options = success(result);
    assert!(
        options["session_token"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    let pk = &options["options"]["publicKey"];
    assert!(B64.decode(pk["challenge"].as_str().unwrap()).unwrap().len() >= 16);
    if jwt.is_empty() {
        assert_eq!(pk["rpId"], RP);
        assert_eq!(pk["userVerification"], "required");
        assert!(pk.get("allowCredentials").is_none_or(|v| v == &json!([])));
    } else {
        assert_eq!(pk["rp"]["id"], RP);
        assert_eq!(pk["authenticatorSelection"]["residentKey"], "required");
        assert_eq!(pk["authenticatorSelection"]["userVerification"], "required");
        assert!(
            pk["pubKeyCredParams"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["alg"] == -7 && p["type"] == "public-key")
        );
    }
    options
}

async fn set(db: &Client, key: &str, value: &str) {
    db.execute("INSERT INTO public.settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&key, &value]).await.unwrap();
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn platform_passkey_registers_and_authenticates_only_its_owner() {
    run_case(0).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn persisted_legacy_handles_remain_usable_for_discoverable_login() {
    run_case(1).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn registration_preserves_authenticator_extensions_without_corrupting_cose() {
    run_case(2).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn public_passkey_flag_matches_login_for_absent_and_stale_switches() {
    run_case(3).await;
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn passkey_begin_checks_only_action_captcha_and_reports_conflicts() {
    run_case(4).await;
}

async fn check_switch(f: &Fixture) {
    let configured = app();
    let disabled = application(panel_config()).unwrap();
    let mut bad = panel_config();
    let config = bad.panel.as_mut().unwrap();
    config.webauthn_enabled = true;
    config.webauthn_rp_id = RP.into();
    config.webauthn_origins = vec!["https://other.invalid".into()];
    let mismatched = application(bad).unwrap();
    for (router, value, expected) in [
        (&configured, None, true),
        (&configured, Some("false"), false),
        (&configured, Some("TRUE"), false),
        (&configured, Some("true"), true),
        (&disabled, Some("true"), false),
        (&mismatched, Some("true"), false),
    ] {
        if let Some(value) = value {
            set(&f.db, SWITCH, value).await;
        } else {
            f.db.execute("DELETE FROM public.settings WHERE key=$1", &[&SWITCH])
                .await
                .unwrap();
        }
        let public = success(
            panel_router_request(
                router.clone(),
                axum::http::Method::GET,
                "/api/v1/settings/public",
                "",
                "",
            )
            .await,
        );
        if expected {
            begin(router, "").await;
        } else {
            rejected(
                post(router, GET, "", json!({})).await,
                403,
                "PASSKEY_DISABLED",
            );
        }
        assert_eq!(public[SWITCH], expected, "stored switch {value:?}");
    }
}

async fn check_action_captcha(f: &Fixture) {
    let router = app();
    set(&f.db, SWITCH, "true").await;
    set(&f.db, "turnstile_enabled", "true").await;
    begin(&router, "").await;
    for key in ["tencent_captcha_enabled", "aliyun_captcha_enabled"] {
        set(&f.db, key, "true").await;
        set(&f.db, "turnstile_enabled", "true").await;
        rejected(
            post(&router, GET, "", json!({})).await,
            503,
            "CAPTCHA_PROVIDER_CONFLICT",
        );
        set(&f.db, "turnstile_enabled", "false").await;
        rejected(
            post(&router, GET, "", json!({})).await,
            501,
            "CAPTCHA_UNSUPPORTED",
        );
        set(&f.db, key, "false").await;
    }
}

async fn run_case(case: u8) {
    let mut f = Fixture::new().await;
    let keys: Vec<_> = SETTINGS.iter().map(|(k, _)| *k).collect();
    let saved =
        f.db.query(
            "SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)",
            &[&keys],
        )
        .await
        .unwrap();
    let outcome = AssertUnwindSafe(async {
        for &(key, value) in SETTINGS {
            set(&f.db, key, value).await;
        }
        match case {
            0 => exercise(&mut f).await,
            1 => exercise_legacy_handles(&mut f).await,
            2 => exercise_extensions(&mut f).await,
            3 => check_switch(&f).await,
            4 => check_action_captcha(&f).await,
            _ => unreachable!(),
        }
    })
    .catch_unwind()
    .await;
    // Keep global settings and synthetic users isolated even on a behavioral RED.
    let tx = f.db.transaction().await.unwrap();
    let existed: Vec<&str> = saved.iter().map(|row| row.get(0)).collect();
    tx.execute(
        "DELETE FROM public.settings WHERE key=ANY($1) AND NOT(key=ANY($2))",
        &[&keys, &existed],
    )
    .await
    .unwrap();
    for row in saved {
        let k: &str = row.get(0);
        let v: &str = row.get(1);
        let when: SystemTime = row.get(2);
        tx.execute(
            "UPDATE public.settings SET value=$2,updated_at=$3 WHERE key=$1",
            &[&k, &v, &when],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let audits =
        f.db.execute(
            "DELETE FROM public.audit_logs WHERE actor_user_id=ANY($1)",
            &[&f.users],
        )
        .await;
    // Both passkey tables cascade on user deletion (migration 191).
    f.cleanup().await;
    audits.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

async fn exercise_legacy_handles(f: &mut Fixture) {
    set(&f.db, SWITCH, "true").await;
    let (id, email, _) = f.user("user").await;
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let hash = worker.hash(PASSWORD.as_bytes()).await.unwrap();
    f.db.execute(
        "UPDATE public.users SET password_hash=$2 WHERE id=$1",
        &[&id, &hash.expose_hash()],
    )
    .await
    .unwrap();
    let jwt = signed_token(
        id,
        &email,
        "user",
        derived_token_version(&email, hash.expose_hash(), 0),
    );
    for size in [16usize, 64] {
        let mut handle = vec![0; size];
        getrandom::fill(&mut handle).unwrap();
        f.db.execute("INSERT INTO public.passkey_user_handles(user_id,user_handle) VALUES($1,$2) ON CONFLICT(user_id) DO UPDATE SET user_handle=$2", &[&id,&handle]).await.unwrap();
        let router = app();
        let device = Device::new();
        let create = begin(&router, &jwt).await;
        assert_eq!(
            B64.decode(
                create["options"]["publicKey"]["user"]["id"]
                    .as_str()
                    .unwrap()
            )
            .unwrap(),
            handle
        );
        success(
            post(
                &router,
                REGISTER,
                &jwt,
                device.registration(&create, ORIGIN),
            )
            .await,
        );
        let get = begin(&router, "").await;
        let response = post(
            &router,
            LOGIN,
            "",
            device.assertion(&get, &B64.encode(handle), ORIGIN, 0x05, &device.key),
        )
        .await;
        assert_eq!(
            response.0,
            StatusCode::OK,
            "{size}-byte persisted handle must authenticate"
        );
        assert_eq!(success(response)["user"]["id"], id);
    }
}

async fn exercise_extensions(f: &mut Fixture) {
    set(&f.db, SWITCH, "true").await;
    let (id, email, _) = f.user("user").await;
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let hash = worker.hash(PASSWORD.as_bytes()).await.unwrap();
    f.db.execute(
        "UPDATE public.users SET password_hash=$2 WHERE id=$1",
        &[&id, &hash.expose_hash()],
    )
    .await
    .unwrap();
    let jwt = signed_token(
        id,
        &email,
        "user",
        derived_token_version(&email, hash.expose_hash(), 0),
    );
    let router = app();
    let device = Device::new();
    let create = begin(&router, &jwt).await;
    let handle = create["options"]["publicKey"]["user"]["id"]
        .as_str()
        .unwrap();
    let mut request = device.registration(&create, ORIGIN);
    let original = B64
        .decode(
            request["credential"]["response"]["attestationObject"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let mut object: Cbor = ciborium::de::from_reader(original.as_slice()).unwrap();
    let Cbor::Map(ref mut entries) = object else {
        panic!("attestation map")
    };
    let auth = entries
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("authData"))
        .unwrap();
    let Cbor::Bytes(ref mut data) = auth.1 else {
        panic!("authenticator data")
    };
    data[32] |= 0x80;
    data.extend_from_slice(&cbor(Cbor::Map(vec![("credProtect".into(), 3.into())])));
    request["credential"]["response"]["attestationObject"] = json!(B64.encode(cbor(object)));
    let summary = post(&router, REGISTER, &jwt, request).await;
    assert_eq!(
        summary.0,
        StatusCode::OK,
        "a valid authenticator extension must preserve the original COSE public key"
    );
    success(summary);
    let get = begin(&router, "").await;
    let pair = success(
        post(
            &router,
            LOGIN,
            "",
            device.assertion(&get, handle, ORIGIN, 0x05, &device.key),
        )
        .await,
    );
    assert_eq!(pair["user"]["id"], id);
}

async fn exercise(f: &mut Fixture) {
    let (id, email, _) = f.user("user").await;
    let (other, second_email, version) = f.user("user").await;
    let second = signed_token(other, &second_email, "user", version);
    let worker = sub2api_auth::password::PasswordWorker::new(Default::default()).unwrap();
    let hash = worker.hash(PASSWORD.as_bytes()).await.unwrap();
    f.db.execute(
        "UPDATE public.users SET password_hash=$2,totp_enabled=true WHERE id=$1",
        &[&id, &hash.expose_hash()],
    )
    .await
    .unwrap();
    let jwt = signed_token(
        id,
        &email,
        "user",
        derived_token_version(&email, hash.expose_hash(), 0),
    );
    let router = app();
    let device = Device::new();
    for (path, token) in [
        (CREATE, jwt.as_str()),
        (REGISTER, jwt.as_str()),
        (GET, ""),
        (LOGIN, ""),
    ] {
        rejected(
            post(&router, path, token, json!({})).await,
            403,
            "PASSKEY_DISABLED",
        );
    }
    set(&f.db, SWITCH, "true").await;
    assert_eq!(
        post(&router, CREATE, "", json!({})).await.0,
        StatusCode::UNAUTHORIZED
    );
    rejected(
        post(&router, CREATE, &jwt, json!({})).await,
        400,
        "PASSWORD_REQUIRED",
    );
    rejected(
        post(&router, CREATE, &jwt, json!({"password":PASSWORD.trim()})).await,
        400,
        "PASSWORD_INCORRECT",
    );
    assert!(
        f.db.query_opt(
            "SELECT 1 FROM public.passkey_user_handles WHERE user_id=$1",
            &[&id]
        )
        .await
        .unwrap()
        .is_none()
    );

    let owner_only = begin(&router, &jwt).await;
    let request = device.registration(&owner_only, ORIGIN);
    rejected(
        post(&router, REGISTER, &second, request.clone()).await,
        400,
        SESSION,
    );
    rejected(post(&router, REGISTER, &jwt, request).await, 400, SESSION);
    let wrong = begin(&router, &jwt).await;
    rejected(
        post(
            &router,
            REGISTER,
            &jwt,
            device.registration(&wrong, OTHER_ORIGIN),
        )
        .await,
        401,
        VERIFY,
    );
    rejected(
        post(&router, REGISTER, &jwt, device.registration(&wrong, ORIGIN)).await,
        400,
        SESSION,
    );
    assert!(
        f.db.query_opt(
            "SELECT 1 FROM public.passkey_credentials WHERE user_id IN ($1,$2)",
            &[&id, &other]
        )
        .await
        .unwrap()
        .is_none()
    );

    let create = begin(&router, &jwt).await;
    let handle = create["options"]["publicKey"]["user"]["id"]
        .as_str()
        .unwrap();
    let raw_handle = B64.decode(handle).unwrap();
    assert!((16..=64).contains(&raw_handle.len()));
    assert!(owner_only["options"]["publicKey"]["user"]["id"] == handle);
    let mut registration = device.registration(&create, ORIGIN);
    registration["user_id"] = json!(other);
    let summary = success(post(&router, REGISTER, &jwt, registration.clone()).await);
    assert!(
        summary["name"] == "Test device"
            && summary["backup"] == false
            && summary["created_at"].is_string()
    );
    assert!(summary.as_object().is_some_and(|v| v.len() == 4));
    let key = summary["id"].as_i64().unwrap();
    rejected(
        post(&router, REGISTER, &jwt, registration).await,
        400,
        SESSION,
    );
    let saved =
        f.db.query_one(
            "SELECT c.id,c.last_used_at IS NULL,octet_length(c.credential_data::text) > 2
         FROM public.passkey_credentials c JOIN public.passkey_user_handles h USING(user_id)
         WHERE c.user_id=$1 AND c.credential_id=$2 AND h.user_handle=$3 AND c.name='Test device'",
            &[&id, &&device.id[..], &raw_handle],
        )
        .await
        .unwrap();
    assert_eq!(saved.get::<_, i64>(0), key);
    assert!(saved.get::<_, bool>(1) && saved.get::<_, bool>(2));
    let again = begin(&router, &jwt).await;
    assert!(
        again["options"]["publicKey"]["excludeCredentials"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == B64.encode(device.id))
    );
    // A fresh application has no registration session or cached credential.
    let router = app();
    let alternate = es256();
    let wrong_handle = B64.encode([0x5a; 32]);
    for (origin, flags, signer, user) in [
        (OTHER_ORIGIN, 0x05, &device.key, handle),
        (ORIGIN, 0x01, &device.key, handle), // present but not verified
        (ORIGIN, 0x05, &alternate, handle),  // valid DER, different signing key
        (ORIGIN, 0x05, &device.key, wrong_handle.as_str()),
    ] {
        let get = begin(&router, "").await;
        let invalid = device.assertion(&get, user, origin, flags, signer);
        rejected(post(&router, LOGIN, "", invalid).await, 401, VERIFY);
        let fixed = device.assertion(&get, handle, ORIGIN, 0x05, &device.key);
        rejected(post(&router, LOGIN, "", fixed).await, 400, SESSION);
    }
    assert!(
        f.db.query_one(
            "SELECT last_used_at IS NULL FROM public.passkey_credentials WHERE id=$1",
            &[&key]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    let get = begin(&router, "").await;
    let mut assertion = device.assertion(&get, handle, ORIGIN, 0x05, &device.key);
    assertion["user_id"] = json!(other);
    assertion["email"] = json!(second_email);
    let pair = success(post(&router, LOGIN, "", assertion.clone()).await);
    assert!(
        pair["user"]["id"] == id
            && pair["token_type"] == "Bearer"
            && pair.get("requires_2fa").is_none()
    );
    assert!(pair["access_token"].is_string() && pair["refresh_token"].is_string());
    rejected(post(&router, LOGIN, "", assertion).await, 400, SESSION);
    let me = success(
        router_json_request(
            router.clone(),
            "GET",
            "/api/v1/auth/me",
            pair["access_token"].as_str().unwrap(),
            json!({}),
        )
        .await,
    );
    assert!(me["id"] == id && me["email"] == email);
    let rotated = success(
        post(
            &router,
            "/api/v1/auth/refresh",
            "",
            json!({"refresh_token":pair["refresh_token"]}),
        )
        .await,
    );
    assert!(
        rotated["refresh_token"].is_string() && rotated["refresh_token"] != pair["refresh_token"]
    );
    let durable: bool = f.db.query_one(
        "SELECT c.last_used_at IS NOT NULL AND u.last_login_at IS NOT NULL AND v.last_login_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM public.passkey_credentials WHERE user_id=v.id)
         FROM public.passkey_credentials c JOIN public.users u ON u.id=c.user_id
         JOIN public.users v ON v.id=$3 WHERE c.id=$1 AND u.id=$2",
        &[&key, &id, &other],
    ).await.unwrap().get(0);
    assert!(durable);
}
