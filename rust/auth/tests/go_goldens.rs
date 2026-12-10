use sub2api_auth::{
    JwtSecret, access_claims, derived_token_version, normalize_email, session_binding_hash,
    sign_hs256, validate_jwt,
};

#[test]
fn independently_generated_go_standard_library_goldens() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("golden_vectors.json")).unwrap();
    let normalized = normalize_email("\u{85}\u{a0}İΣ@EXAMPLE.TEST\u{3000}");
    assert_eq!(normalized, fixture["normalized"].as_str().unwrap());
    let version =
        derived_token_version("\u{85}\u{a0}İΣ@EXAMPLE.TEST\u{3000}", "$2a$10$synthetic", 7);
    assert_eq!(version, fixture["version"].as_i64().unwrap());
    let binding = session_binding_hash(" 192.0.2.1 ", " synthetic UA ");
    assert_eq!(binding, fixture["binding"].as_str().unwrap());
    let claims = access_claims(
        7,
        "a<&>@example.test\u{2028}",
        "user",
        version,
        "00112233445566778899aabbccddeeff",
        &binding,
        1700000000,
        60,
    )
    .unwrap();
    let key = JwtSecret::new("synthetic-test-secret-only-not-a-production-secret");
    assert_eq!(
        sign_hs256(&claims, &key).unwrap(),
        fixture["tokens"]["HS256"].as_str().unwrap()
    );
    for alg in ["HS256", "HS384", "HS512"] {
        assert_eq!(
            validate_jwt(fixture["tokens"][alg].as_str().unwrap(), &key, 1700000000).unwrap(),
            claims
        );
    }
}
