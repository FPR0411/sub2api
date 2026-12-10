use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, UNIX_EPOCH},
};
use sub2api_server::profile::project;
use sub2api_store::{
    identity::{Identity, SecretString},
    profile::{ProfileExtras, StoredAuthIdentity, StoredAvatar},
};
fn user() -> Identity {
    Identity {
        id: 7,
        email: "alice@example.test".into(),
        password_hash: SecretString::new("synthetic-password-secret".into()),
        role: "user".into(),
        status: "active".into(),
        balance: "123.00000001".into(),
        frozen_balance: "0.12500000".into(),
        concurrency: 3,
        username: "Alice".into(),
        notes: "admin-secret-not-public".into(),
        totp_secret_encrypted: Some(SecretString::new("totp-secret".into())),
        totp_enabled: true,
        totp_enabled_at: None,
        signup_source: "email".into(),
        last_login_at: None,
        last_active_at: None,
        created_at: UNIX_EPOCH,
        updated_at: UNIX_EPOCH,
        deleted_at: None,
        restrict_public_groups: false,
        balance_notify_enabled: true,
        balance_notify_threshold_type: "fixed".into(),
        balance_notify_threshold: None,
        balance_notify_extra_emails: "[]".into(),
        total_recharged: "23.00000000".into(),
        rpm_limit: 42,
        allowed_groups: vec![],
    }
}
fn extras() -> ProfileExtras {
    ProfileExtras {
        avatar: None,
        identities: vec![],
    }
}
fn record(provider: &str, key: &str, subject: &str, metadata: Value) -> StoredAuthIdentity {
    StoredAuthIdentity {
        provider_type: provider.into(),
        provider_key: key.into(),
        provider_subject: subject.into(),
        issuer: Some("internal-issuer-not-public".into()),
        verified_at: None,
        metadata_json: metadata.to_string(),
        created_at: UNIX_EPOCH,
        updated_at: UNIX_EPOCH,
    }
}
#[test]
fn legacy_normal_email_has_bound_identity_and_exact_aliases() {
    let result = project(&user(), &extras(), &BTreeMap::new(), Some("standard")).unwrap();
    assert_eq!(
        result["identities"]["email"]["bound"], true,
        "Go legacy normal-email fallback must be preserved"
    );
    assert_eq!(
        result["identities"]["email"]["subject_hint"],
        "a***e@example.test"
    );
    assert_eq!(result["auth_bindings"], result["identities"]);
    assert_eq!(result["identity_bindings"], result["identities"]);
    assert_eq!(result["run_mode"], "standard");
}
#[test]
fn dto_nullability_omission_and_secret_exclusion_match_source() {
    let result = project(&user(), &extras(), &BTreeMap::new(), None).unwrap();
    for key in [
        "run_mode",
        "avatar_url",
        "avatar_source",
        "username_source",
        "display_name_source",
        "nickname_source",
        "profile_sources",
        "last_active_at",
        "deleted_at",
        "api_keys",
        "subscriptions",
        "notes",
        "password_hash",
        "totp_secret_encrypted",
        "signup_source",
        "restrict_public_groups",
    ] {
        assert!(result.get(key).is_none(), "unexpected {key}");
    }
    assert!(result["allowed_groups"].is_null());
    assert!(result["balance_notify_threshold"].is_null());
    assert!(result["balance_notify_extra_emails"].is_null());
    assert_eq!(result["created_at"], "1970-01-01T00:00:00Z");
    for provider in ["email", "linuxdo", "oidc", "wechat", "dingtalk"] {
        let summary = &result["identities"][provider];
        assert_eq!(summary["provider"], provider);
        for key in ["bound", "bound_count", "can_bind", "can_unbind"] {
            assert!(summary.get(key).is_some());
        }
        assert!(summary.get("avatar_url").is_none());
        assert!(summary.get("metadata").is_none());
        assert!(summary.get("provider_subject").is_none());
    }
    assert_eq!(
        result["identities"]["linuxdo"]["bind_start_path"],
        "/api/v1/auth/oauth/linuxdo/bind/start?intent=bind_current_user&redirect=%2Fsettings%2Fprofile"
    );
}
#[test]
fn counts_primary_selection_casefold_and_provider_flags_are_faithful() {
    let mut u = user();
    u.email = "user@linuxdo-connect.invalid".into();
    u.signup_source = "linuxdo".into();
    let mut e = extras();
    e.identities = vec![
        record(" LINUXDO ", "z", "subject-old", json!({"name":"Old"})),
        record(
            "linuxdo",
            "a",
            "subject-new",
            json!({"display_name":" New ","secret":"never-public"}),
        ),
        record("oidc", "issuer-b", "other", json!({})),
        record("wechat", "wechat", "wx", json!({})),
        record("dingtalK", "ding", "ding-user", json!({})),
    ];
    e.identities[1].verified_at = Some(UNIX_EPOCH + Duration::from_secs(20));
    let result = project(&u, &e, &BTreeMap::new(), None).unwrap();
    assert_eq!(result["identities"]["linuxdo"]["bound_count"], 2);
    assert_eq!(result["identities"]["linuxdo"]["display_name"], "New");
    assert_eq!(result["identities"]["linuxdo"]["provider_key"], "a");
    assert_eq!(result["identities"]["linuxdo"]["can_unbind"], true);
    assert_eq!(result["identities"]["email"]["bound"], false);
    assert_eq!(result["dingtalk_bound"], true);
    let text = result.to_string();
    assert!(!text.contains("never-public"));
    assert!(!text.contains("internal-issuer"));
    e.identities.truncate(1);
    let result = project(&u, &e, &BTreeMap::new(), None).unwrap();
    assert_eq!(result["identities"]["linuxdo"]["can_unbind"], false);
    assert_eq!(
        result["identities"]["linuxdo"]["note_key"],
        "profile.authBindings.notes.bindAnotherBeforeUnbind"
    );
}
#[test]
fn bound_email_display_fallback_and_login_compatibility_are_distinct() {
    let mut u = user();
    u.signup_source = "oidc".into();
    let mut e = extras();
    e.identities = vec![
        record(
            "email",
            "email",
            "alice@example.test",
            json!({"source":"oauth_compat_backfill"}),
        ),
        record("oidc", "idp", "abc", json!({})),
    ];
    let result = project(&u, &e, &BTreeMap::new(), None).unwrap();
    assert_eq!(result["email_bound"], true);
    assert_eq!(result["identities"]["oidc"]["can_unbind"], false);
    e.identities[0].metadata_json =
        json!({"source":"auth_service_login_backfill","email":"alt@example.test"}).to_string();
    let result = project(&u, &e, &BTreeMap::new(), None).unwrap();
    assert_eq!(
        result["identities"]["email"]["display_name"],
        "alt@example.test"
    );
    assert_eq!(result["identities"]["oidc"]["can_unbind"], true);
}
#[test]
fn raw_settings_control_only_unbound_bind_action_and_wechat_capabilities() {
    let u = user();
    let e = extras();
    for raw in ["false", " true ", "TRUE", "0"] {
        let settings = BTreeMap::from([("linuxdo_connect_enabled".into(), raw.into())]);
        let result = project(&u, &e, &settings, None).unwrap();
        assert_eq!(result["identities"]["linuxdo"]["can_bind"], false);
        assert!(
            result["identities"]["linuxdo"]
                .get("bind_start_path")
                .is_none()
        );
    }
    for raw in ["", "  ", "true"] {
        let settings = BTreeMap::from([("linuxdo_connect_enabled".into(), raw.into())]);
        assert_eq!(
            project(&u, &e, &settings, None).unwrap()["identities"]["linuxdo"]["can_bind"],
            true
        );
    }
    let settings = BTreeMap::from([
        ("wechat_connect_enabled".into(), "true".into()),
        ("wechat_connect_mode".into(), "mobile".into()),
    ]);
    assert_eq!(
        project(&u, &e, &settings, None).unwrap()["identities"]["wechat"]["can_bind"],
        false
    );
    let mut settings = settings;
    settings.insert("wechat_connect_mp_enabled".into(), " true ".into());
    assert_eq!(
        project(&u, &e, &settings, None).unwrap()["identities"]["wechat"]["can_bind"],
        true
    );
    let mut e = e;
    e.identities
        .push(record("linuxdo", "linuxdo", "abc", json!({})));
    settings.insert("linuxdo_connect_enabled".into(), "false".into());
    assert_eq!(
        project(&u, &e, &settings, None).unwrap()["identities"]["linuxdo"]["bound"],
        true
    );
}
#[test]
fn avatar_url_is_preserved_and_sources_require_matching_bound_metadata() {
    let u = user();
    let mut e = extras();
    e.avatar = Some(StoredAvatar {
        storage_provider: "local".into(),
        storage_key: "secret-storage-key".into(),
        url: " /api/v1/user/avatar/x ".into(),
        content_type: "image/png".into(),
        byte_size: 3,
        sha256: "private-hash".into(),
    });
    e.identities.push(record(
        "oidc",
        "oidc",
        "abc",
        json!({"suggested_avatar_url":"/api/v1/user/avatar/x","suggested_display_name":"Alice"}),
    ));
    let result = project(&u, &e, &BTreeMap::new(), None).unwrap();
    assert_eq!(result["avatar_url"], " /api/v1/user/avatar/x ");
    assert_eq!(
        result["avatar_source"],
        json!({"provider":"oidc","source":"oidc"})
    );
    for field in ["username_source", "display_name_source", "nickname_source"] {
        assert_eq!(result[field], result["avatar_source"]);
    }
    assert_eq!(result["profile_sources"]["avatar"], result["avatar_source"]);
    assert!(!result.to_string().contains("secret-storage-key"));
    assert!(!result.to_string().contains("private-hash"));
    let mut u = u;
    u.username = "Edited".into();
    let result = project(&u, &e, &BTreeMap::new(), None).unwrap();
    assert!(result.get("username_source").is_none());
    assert!(result["profile_sources"].get("username").is_none());
}
#[test]
fn precise_storage_numbers_become_go_float_numbers_and_rfc3339nano_timestamps() {
    let mut u = user();
    u.allowed_groups = vec![2, 9];
    u.balance = "9007199254740993.00000001".into();
    u.balance_notify_threshold = Some("0.00000001".into());
    u.created_at = UNIX_EPOCH + Duration::new(1, 123_400_000);
    u.last_active_at = Some(UNIX_EPOCH - Duration::new(1, 500_000_000));
    let result = project(&u, &extras(), &BTreeMap::new(), Some("simple")).unwrap();
    assert!(result["balance"].is_number());
    assert_eq!(result["balance"].as_f64(), Some(9007199254740994.0));
    assert_eq!(result["balance_notify_threshold"].as_f64(), Some(1e-8));
    assert_eq!(result["created_at"], "1970-01-01T00:00:01.1234Z");
    assert_eq!(result["last_active_at"], "1969-12-31T23:59:58.5Z");
    assert_eq!(result["allowed_groups"], json!([2, 9]));
}
#[test]
fn notify_emails_keep_legacy_and_new_json_semantics() {
    let mut u = user();
    for (raw, expected) in [
        (
            "[\" a@x.test \",\"\"]",
            json!([{"email":"a@x.test","disabled":false,"verified":false}]),
        ),
        (
            "[{\"email\":\" a@x.test \",\"verified\":true}]",
            json!([{"email":" a@x.test ","disabled":false,"verified":true}]),
        ),
        ("malformed", Value::Null),
        ("[]", Value::Null),
        ("null", json!([])),
        (
            "[null]",
            json!([{"email":"","disabled":false,"verified":false}]),
        ),
    ] {
        u.balance_notify_extra_emails = raw.into();
        assert_eq!(
            project(&u, &extras(), &BTreeMap::new(), None).unwrap()["balance_notify_extra_emails"],
            expected,
            "raw={raw}"
        );
    }
}
#[test]
fn invalid_numbers_metadata_and_oversized_inputs_fail_without_secret_details() {
    let mut u = user();
    u.balance = "NaN-secret".into();
    let error = project(&u, &extras(), &BTreeMap::new(), None).unwrap_err();
    assert!(!format!("{error:?} {error}").contains("NaN-secret"));
    u.balance = "Infinity".into();
    assert!(project(&u, &extras(), &BTreeMap::new(), None).is_err());
    u.balance = "0".into();
    let mut e = extras();
    e.identities.push(record("email", "email", "x", json!({})));
    e.identities[0].metadata_json = "[]".into();
    assert!(project(&u, &e, &BTreeMap::new(), None).is_err());
    e.identities[0].metadata_json = "{".into();
    assert!(project(&u, &e, &BTreeMap::new(), None).is_err());
    u.email = "x".repeat(16_385);
    assert!(project(&u, &extras(), &BTreeMap::new(), None).is_err());
}
