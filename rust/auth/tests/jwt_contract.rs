use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384, Sha512};
use sub2api_auth::{
    JwtClaims, JwtError, JwtSecret, MAX_TOKEN_BYTES, access_claims, derived_token_version,
    normalize_email, session_binding_hash, sign_hs256, validate_jwt,
};
const KEY: &[u8] = b"synthetic-test-secret-only-not-a-production-secret";
fn signed_raw(algorithm: &str, payload: &str) -> String {
    let header = format!(r#"{{"alg":"{algorithm}","typ":"JWT"}}"#);
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    macro_rules! signature {
        ($t:ty) => {{
            let mut mac = Hmac::<$t>::new_from_slice(KEY).unwrap();
            mac.update(input.as_bytes());
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        }};
    }
    let signature = match algorithm {
        "HS384" => signature!(Sha384),
        "HS512" => signature!(Sha512),
        _ => signature!(Sha256),
    };
    format!("{input}.{signature}")
}
#[test]
fn accepts_three_hmac_algorithms_and_only_those() {
    let key = JwtSecret::new(KEY);
    for alg in ["HS256", "HS384", "HS512"] {
        assert_eq!(
            validate_jwt(&signed_raw(alg, r#"{"user_id":7}"#), &key, 0)
                .unwrap()
                .user_id,
            7
        );
    }
    for alg in ["none", "RS256", "hs256", "HS1024", ""] {
        assert_eq!(
            validate_jwt(&signed_raw(alg, "{}"), &key, 0),
            Err(JwtError::InvalidToken)
        );
    }
}
#[test]
fn optional_original_claims_and_go_numeric_dates_are_preserved() {
    let payload = r#"{"user_id":null,"email":null,"role":null,"token_version":null,"sid":null,"bnd":null,"aud":"ignored-audience","exp":"1700000060.75","nbf":1700000000.9,"iat":9999999999,"iss":"unconfigured-issuer","sub":"unconfigured-subject","jti":"id","unknown":true}"#;
    let claims = validate_jwt(
        &signed_raw("HS256", payload),
        &JwtSecret::new(KEY),
        1700000000,
    )
    .unwrap();
    assert_eq!(claims.user_id, 0);
    assert_eq!(claims.exp, Some(1700000060));
    assert_eq!(claims.nbf, Some(1700000000));
    assert_eq!(claims.iat, Some(9999999999));
    assert_eq!(claims.aud, ["ignored-audience"]);
    assert_eq!(
        validate_jwt(&signed_raw("HS256", "null"), &JwtSecret::new(KEY), 0),
        Ok(JwtClaims::default())
    );
}
#[test]
fn go_case_insensitive_field_names_and_last_duplicate_win() {
    let token = signed_raw(
        "HS256",
        r#"{"user_id":1,"USER_ID":9,"exp":10,"exp":50,"EMAIL":"ALICE@example.test"}"#,
    );
    let claims = validate_jwt(&token, &JwtSecret::new(KEY), 20).unwrap();
    assert_eq!(claims.user_id, 9);
    assert_eq!(claims.exp, Some(50));
    assert_eq!(claims.email, "ALICE@example.test");
}
#[test]
fn temporal_boundaries_fail_closed_without_iat_policy_invention() {
    let key = JwtSecret::new(KEY);
    assert_eq!(
        validate_jwt(&signed_raw("HS256", r#"{"nbf":11}"#), &key, 10),
        Err(JwtError::InvalidToken)
    );
    assert!(
        validate_jwt(
            &signed_raw("HS256", r#"{"nbf":10,"iat":9999999999}"#),
            &key,
            10
        )
        .is_ok()
    );
    assert!(matches!(
        validate_jwt(&signed_raw("HS256", r#"{"exp":10,"nbf":11}"#), &key, 10),
        Err(JwtError::Expired { .. })
    ));
    for payload in [
        r#"{"exp":true}"#,
        r#"{"nbf":"invalid"}"#,
        r#"{"iat":{}}"#,
        r#"{"aud":[1]}"#,
        r#"{"user_id":1.5}"#,
        r#"{"email":42}"#,
    ] {
        assert_eq!(
            validate_jwt(&signed_raw("HS256", payload), &key, 0),
            Err(JwtError::InvalidToken),
            "{payload}"
        );
    }
}
#[test]
fn signature_wrong_key_and_changed_signature_are_rejected() {
    let token = signed_raw("HS256", r#"{"exp":1}"#);
    assert_eq!(
        validate_jwt(&token, &JwtSecret::new(b"different-key"), 10),
        Err(JwtError::InvalidToken)
    );
    let (input, sig) = token.rsplit_once('.').unwrap();
    let mut sig = URL_SAFE_NO_PAD.decode(sig).unwrap();
    sig[0] ^= 1;
    assert_eq!(
        validate_jwt(
            &format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)),
            &JwtSecret::new(KEY),
            0
        ),
        Err(JwtError::InvalidToken)
    );
}
#[test]
fn byte_cap_is_checked_before_any_decode() {
    assert_eq!(
        validate_jwt(&"x".repeat(MAX_TOKEN_BYTES + 1), &JwtSecret::new(KEY), 0),
        Err(JwtError::TokenTooLarge)
    );
    assert_eq!(
        validate_jwt(&"x".repeat(MAX_TOKEN_BYTES), &JwtSecret::new(KEY), 0),
        Err(JwtError::InvalidToken)
    );
    let token = signed_raw("HS256", &format!(r#"{{"extra":"{}"}}"#, "a".repeat(7000)));
    assert_eq!(
        validate_jwt(&token, &JwtSecret::new(KEY), 0),
        Err(JwtError::TokenTooLarge)
    );
}
#[test]
fn malformed_tokens_are_bounded_and_never_panic() {
    let key = JwtSecret::new(KEY);
    for count in 0..=128 {
        let token = format!("{}.{}", "a".repeat(count), "~".repeat(count));
        assert!(validate_jwt(&token, &key, 0).is_err());
    }
    for token in [
        "",
        ".",
        "..",
        "...",
        "a.b.c.d",
        "é.é.é",
        "e30=.e30.x",
        "e30.e30=._",
        "{}",
    ] {
        assert!(validate_jwt(token, &key, 0).is_err());
    }
}
#[test]
fn debug_never_contains_secret() {
    let debug = format!("{:?}", JwtSecret::new(KEY));
    assert_eq!(debug, "JwtSecret([REDACTED])");
    assert!(!debug.contains("synthetic-test"));
}
#[test]
fn go_scalar_lowercase_and_whitespace_policy() {
    assert_eq!(
        normalize_email(" \tALICE@EXAMPLE.TEST\r\n"),
        "alice@example.test"
    );
    assert_eq!(
        normalize_email("\u{85}\u{a0}İΣ@EXAMPLE.TEST\u{3000}"),
        "iσ@example.test"
    );
    assert_eq!(
        normalize_email("\u{200b}A@B.TEST\u{200b}"),
        "\u{200b}a@b.test\u{200b}"
    );
    assert_eq!(
        derived_token_version(" A@B.TEST ", "$2a$10$synthetic", 0),
        derived_token_version("a@b.test", "$2a$10$synthetic", 0)
    );
    assert_ne!(
        derived_token_version("a@b.test", "hash", 0),
        derived_token_version("a@b.test", "hash ", 0)
    );
    assert_eq!(
        derived_token_version("a@b.test", "hash", 7),
        derived_token_version("a@b.test", "hash", 0) ^ 7
    );
    assert_eq!(session_binding_hash(" \t", "\n"), "");
    assert_eq!(
        session_binding_hash(" 192.0.2.1 ", " synthetic UA "),
        session_binding_hash("192.0.2.1", "synthetic UA")
    );
    assert_ne!(
        session_binding_hash("192.0.2.1", "UA"),
        session_binding_hash("192.0.2.2", "UA")
    );
}
#[test]
fn claims_and_expired_error_debug_redact_identity_and_session_values() {
    let claims = access_claims(
        7,
        "private-identity@example.test",
        "admin",
        123,
        "private-session-id",
        "private-binding-hash",
        0,
        10,
    )
    .unwrap();
    for debug in [
        format!("{claims:?}"),
        format!(
            "{:?}",
            JwtError::Expired {
                claims: Box::new(claims)
            }
        ),
    ] {
        for private in [
            "private-identity",
            "private-session-id",
            "private-binding-hash",
        ] {
            assert!(!debug.contains(private), "Debug leaked {private}");
        }
        assert!(debug.contains("REDACTED"));
    }
}

#[test]
fn outgoing_claims_byte_and_audience_budgets_fail_closed() {
    let key = JwtSecret::new(KEY);
    let mut claims = JwtClaims {
        email: "x".repeat(MAX_TOKEN_BYTES + 1),
        ..JwtClaims::default()
    };
    assert_eq!(
        sub2api_auth::check_claims_budget(&claims),
        Err(JwtError::TokenTooLarge)
    );
    assert_eq!(sign_hs256(&claims, &key), Err(JwtError::TokenTooLarge));
    claims.email.clear();
    claims.aud = vec![String::new(); MAX_TOKEN_BYTES];
    assert_eq!(sign_hs256(&claims, &key), Err(JwtError::TokenTooLarge));
    claims.aud = vec!["x".repeat(MAX_TOKEN_BYTES / 2); 3];
    assert_eq!(sign_hs256(&claims, &key), Err(JwtError::TokenTooLarge));
}

#[test]
fn issuer_preserves_go_serialization_and_omits_empty_session_fields() {
    let mut claims = access_claims(
        7,
        "a<&>@example.test\u{2028}",
        "user",
        42,
        "",
        "",
        1700000000,
        60,
    )
    .unwrap();
    claims.aud = vec!["one".into()];
    let token = sign_hs256(&claims, &JwtSecret::new(KEY)).unwrap();
    let payload = String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(payload.contains(r#"a\u003c\u0026\u003e@example.test\u2028"#));
    assert!(!payload.contains("\"sid\""));
    assert!(!payload.contains("\"bnd\""));
    assert!(payload.contains(r#""aud":["one"]"#));
}
