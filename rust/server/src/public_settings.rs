#![allow(clippy::too_many_lines)]
//! Public settings projection for the login/home shell. Reads the real `settings`
//! table and never invents defaults for a value the original does not default.
//! Captcha/notify secrets are never included; only the original public site keys.
mod login_agreement;

use crate::{AppState, panel::Panel};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use sub2api_store::settings::SettingsLimits;

const KEYS: &[&str] = &[
    "registration_enabled",
    "email_verify_enabled",
    "force_email_on_third_party_signup",
    "registration_email_suffix_whitelist",
    "registration_email_domain_quota_enabled",
    "promo_code_enabled",
    "password_reset_enabled",
    "invitation_code_enabled",
    "totp_enabled",
    "passkey_enabled",
    "login_agreement_enabled",
    "login_agreement_mode",
    "login_agreement_updated_at",
    "login_agreement_documents",
    "turnstile_enabled",
    "turnstile_site_key",
    "tencent_captcha_enabled",
    "tencent_captcha_app_id",
    "tencent_captcha_region",
    "aliyun_captcha_enabled",
    "aliyun_captcha_scene_id",
    "aliyun_captcha_prefix",
    "aliyun_captcha_region",
    "site_name",
    "site_logo",
    "site_subtitle",
    "api_base_url",
    "contact_info",
    "doc_url",
    "home_content",
    "compact_home_enabled",
    "hide_ccs_import_button",
    "purchase_subscription_enabled",
    "purchase_subscription_url",
    "table_default_page_size",
    "table_page_size_options",
    "custom_menu_items",
    "custom_endpoints",
    "dingtalk_connect_enabled",
    "linuxdo_connect_enabled",
    "wechat_oauth_enabled",
    "wechat_oauth_open_enabled",
    "wechat_oauth_mp_enabled",
    "wechat_oauth_mobile_enabled",
    "oidc_connect_enabled",
    "oidc_connect_provider_name",
    "github_oauth_enabled",
    "google_oauth_enabled",
    "backend_mode_enabled",
    "mcp_enabled",
    "payment_enabled",
    "BALANCE_PAYMENT_DISABLED",
    "balance_low_notify_enabled",
    "account_quota_notify_enabled",
    "balance_low_notify_threshold",
    "balance_low_notify_recharge_url",
    "channel_monitor_enabled",
    "channel_monitor_mode",
    "channel_monitor_default_interval_seconds",
    "channel_monitor_hide_throughput",
    "channel_monitor_show_quota",
    "channel_monitor_hide_user_ranking",
    "available_channels_enabled",
    "subscription_enabled",
    "model_plaza_enabled",
    "model_plaza_require_auth",
    "plugin_management_enabled",
    "affiliate_enabled",
    "risk_control_enabled",
    "allow_user_view_error_requests",
];

fn unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "code": 503,
            "reason": "SERVICE_UNAVAILABLE",
            "message": "service temporarily unavailable"
        })),
    )
        .into_response()
}

// Most settings use Go's exact `== "true"`. Only the monitor and
// subscription fields explicitly use the source's relaxed helpers.
fn is_false(value: Option<&str>) -> bool {
    value.is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "false" | "0" | "off" | "disabled"
        )
    })
}
fn is_true(value: Option<&str>) -> bool {
    value == Some("true")
}
fn is_relaxed_true(value: Option<&str>) -> bool {
    value.is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "on" | "enabled"
        )
    })
}
/// Go returns the raw stored string for most public fields (no trimming).
fn text(values: &sub2api_store::settings::SettingsValues, key: &str) -> String {
    values.get(key).unwrap_or_default().to_owned()
}
/// Only `purchase_subscription_url` is TrimSpace-d in the original service.
fn trimmed_text(values: &sub2api_store::settings::SettingsValues, key: &str) -> String {
    values.get(key).unwrap_or_default().trim().to_owned()
}
fn registration_email_suffixes(raw: &str) -> Vec<String> {
    // Go unmarshals into []string: null acts like an empty string, but any
    // other non-string element rejects the entire persisted value.
    let Ok(items) = serde_json::from_str::<Vec<Option<String>>>(raw.trim()) else {
        return Vec::new();
    };
    normalize_registration_suffixes(items.into_iter().flatten())
}

pub(super) fn normalize_registration_suffixes(items: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    items
        .filter_map(|raw| {
            // Go applies simple (single-codepoint) Unicode lowercase.
            let value: String = raw
                .trim()
                .chars()
                .filter_map(|ch| ch.to_lowercase().next())
                .collect();
            let (prefix, domain) = match value.strip_prefix("*.") {
                Some(domain) => ("*.", domain),
                None => ("@", value.strip_prefix('@').unwrap_or(&value)),
            };
            let valid = domain.contains('.')
                && domain.split('.').all(|label| {
                    let bytes = label.as_bytes();
                    bytes.len() <= 63
                        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                        && bytes
                            .iter()
                            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                });
            valid.then(|| format!("{prefix}{domain}"))
        })
        .filter(|suffix| seen.insert(suffix.clone()))
        .collect()
}
// Decode into the original public DTOs rather than returning raw JSON from the
// settings table. Unknown fields must not be exposed to unauthenticated users.
#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
struct CustomMenuItem {
    id: String,
    label: String,
    icon_svg: String,
    url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    page_slug: String,
    visibility: String,
    sort_order: i64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hide_open_button: bool,
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
struct CustomEndpoint {
    name: String,
    endpoint: String,
    description: String,
}

fn public_menu_items(raw: &str) -> serde_json::Value {
    let items = serde_json::from_str::<Vec<CustomMenuItem>>(raw).unwrap_or_default();
    serde_json::to_value(
        items
            .into_iter()
            .filter(|item| item.visibility != "admin")
            .collect::<Vec<_>>(),
    )
    .expect("custom menu DTO is serializable")
}

fn public_endpoints(raw: &str) -> serde_json::Value {
    let items = serde_json::from_str::<Vec<CustomEndpoint>>(raw).unwrap_or_default();
    serde_json::to_value(items).expect("custom endpoint DTO is serializable")
}

fn integer(values: &sub2api_store::settings::SettingsValues, key: &str, fallback: i64) -> i64 {
    values
        .get(key)
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .unwrap_or(fallback)
}
fn number(values: &sub2api_store::settings::SettingsValues, key: &str) -> f64 {
    values
        .get(key)
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
        .unwrap_or(0.0)
}

fn table_preferences(values: &sub2api_store::settings::SettingsValues) -> (i64, Vec<i64>) {
    let size = integer(values, "table_default_page_size", 20);
    let size = if (5..=1000).contains(&size) { size } else { 20 };
    let mut options = values
        .get("table_page_size_options")
        .and_then(|raw| serde_json::from_str::<Vec<i64>>(raw).ok())
        .unwrap_or_default();
    options.retain(|option| (5..=1000).contains(option));
    options.sort_unstable();
    options.dedup();
    if options.is_empty() {
        options = vec![10, 20, 50];
    }
    (size, options)
}

fn project(
    panel: &Panel,
    values: &sub2api_store::settings::SettingsValues,
    utc_offset: String,
) -> serde_json::Value {
    // Go `getStringOrDefault`: any non-empty stored value wins verbatim.
    let site_name = match values.get("site_name") {
        Some(raw) if !raw.is_empty() => raw.to_owned(),
        _ => "Sub2API".to_owned(),
    };
    let site_subtitle = match values.get("site_subtitle") {
        Some(raw) if !raw.is_empty() => raw.to_owned(),
        _ => "Subscription to API Conversion Platform".to_owned(),
    };
    let threshold = number(values, "balance_low_notify_threshold");
    let (page_size, page_size_options) = table_preferences(values);
    let documents =
        login_agreement::parse(values.get("login_agreement_documents").unwrap_or_default());
    let updated_at = values
        .get("login_agreement_updated_at")
        .unwrap_or_default()
        .trim();
    let updated_at = if updated_at.is_empty() {
        "2026-03-31"
    } else {
        updated_at
    };
    let revision = login_agreement::revision(updated_at, &documents);
    let mut out = serde_json::Map::new();
    macro_rules! bool_field {
        ($key:literal) => {
            out.insert(
                $key.into(),
                serde_json::Value::Bool(is_true(values.get($key))),
            );
        };
        ($key:literal, $expr:expr) => {
            out.insert($key.into(), serde_json::Value::Bool($expr));
        };
    }
    macro_rules! text_field {
        ($key:literal) => {
            out.insert($key.into(), serde_json::Value::String(text(values, $key)));
        };
        ($key:literal, $value:expr) => {
            out.insert($key.into(), serde_json::Value::String($value));
        };
    }
    bool_field!("registration_enabled");
    bool_field!("email_verify_enabled");
    bool_field!("force_email_on_third_party_signup");
    out.insert(
        "registration_email_suffix_whitelist".into(),
        serde_json::json!(registration_email_suffixes(
            values
                .get("registration_email_suffix_whitelist")
                .unwrap_or_default()
        )),
    );
    bool_field!("registration_email_domain_quota_enabled");
    bool_field!(
        "promo_code_enabled",
        values.get("promo_code_enabled") != Some("false")
    );
    bool_field!(
        "password_reset_enabled",
        is_true(values.get("email_verify_enabled"))
            && is_true(values.get("password_reset_enabled"))
    );
    bool_field!("invitation_code_enabled");
    bool_field!("totp_enabled");
    bool_field!("passkey_enabled");
    bool_field!(
        "login_agreement_enabled",
        is_true(values.get("login_agreement_enabled")) && !documents.is_empty()
    );
    let mode = if values
        .get("login_agreement_mode")
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("checkbox")
    {
        "checkbox"
    } else {
        "modal"
    };
    text_field!("login_agreement_mode", mode.to_owned());
    text_field!("login_agreement_updated_at", updated_at.to_owned());
    text_field!("login_agreement_revision", revision);
    out.insert(
        "login_agreement_documents".into(),
        serde_json::to_value(documents).expect("agreement documents are serializable"),
    );
    bool_field!("turnstile_enabled");
    text_field!("turnstile_site_key");
    bool_field!("tencent_captcha_enabled");
    text_field!("tencent_captcha_app_id");
    text_field!("tencent_captcha_region");
    bool_field!("aliyun_captcha_enabled");
    text_field!("aliyun_captcha_scene_id");
    text_field!("aliyun_captcha_prefix");
    text_field!("aliyun_captcha_region");
    text_field!("site_name", site_name);
    text_field!("site_logo");
    text_field!("site_subtitle", site_subtitle);
    text_field!("api_base_url");
    text_field!("contact_info");
    text_field!("doc_url");
    out.insert(
        "home_content".into(),
        serde_json::Value::String(values.get("home_content").unwrap_or_default().to_owned()),
    );
    bool_field!("compact_home_enabled");
    bool_field!("hide_ccs_import_button");
    bool_field!("purchase_subscription_enabled");
    text_field!(
        "purchase_subscription_url",
        trimmed_text(values, "purchase_subscription_url")
    );
    out.insert(
        "table_default_page_size".into(),
        serde_json::Value::from(page_size),
    );
    out.insert(
        "table_page_size_options".into(),
        serde_json::json!(page_size_options),
    );
    out.insert(
        "custom_menu_items".into(),
        public_menu_items(values.get("custom_menu_items").unwrap_or_default()),
    );
    out.insert(
        "custom_endpoints".into(),
        public_endpoints(values.get("custom_endpoints").unwrap_or_default()),
    );
    bool_field!(
        "dingtalk_oauth_enabled",
        is_true(values.get("dingtalk_connect_enabled"))
    );
    bool_field!(
        "linuxdo_oauth_enabled",
        is_true(values.get("linuxdo_connect_enabled"))
    );
    bool_field!("wechat_oauth_enabled");
    bool_field!("wechat_oauth_open_enabled");
    bool_field!("wechat_oauth_mp_enabled");
    bool_field!("wechat_oauth_mobile_enabled");
    bool_field!(
        "oidc_oauth_enabled",
        is_true(values.get("oidc_connect_enabled"))
    );
    let provider = values
        .get("oidc_connect_provider_name")
        .unwrap_or_default()
        .trim();
    text_field!(
        "oidc_oauth_provider_name",
        if provider.is_empty() {
            "OIDC".to_owned()
        } else {
            provider.to_owned()
        }
    );
    bool_field!("github_oauth_enabled");
    bool_field!("google_oauth_enabled");
    bool_field!("backend_mode_enabled");
    bool_field!("mcp_enabled", false);
    bool_field!("payment_enabled");
    bool_field!(
        "payment_balance_disabled",
        is_true(values.get("BALANCE_PAYMENT_DISABLED"))
    );
    text_field!("version", env!("CARGO_PKG_VERSION").to_owned());
    text_field!("server_timezone", panel.store.server_timezone().to_owned());
    text_field!("server_utc_offset", utc_offset);
    bool_field!("balance_low_notify_enabled");
    bool_field!("account_quota_notify_enabled");
    out.insert(
        "balance_low_notify_threshold".into(),
        serde_json::Value::from(threshold),
    );
    text_field!("balance_low_notify_recharge_url");
    bool_field!(
        "channel_monitor_enabled",
        !is_false(values.get("channel_monitor_enabled"))
    );
    let monitor_mode = if values
        .get("channel_monitor_mode")
        .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("v2"))
    {
        "v2"
    } else {
        "v1"
    };
    text_field!("channel_monitor_mode", monitor_mode.into());
    let interval = integer(values, "channel_monitor_default_interval_seconds", 60);
    // Original semantics: nonpositive stored values mean not provided.
    let interval = if interval <= 0 {
        0
    } else {
        interval.clamp(15, 3600)
    };
    out.insert(
        "channel_monitor_default_interval_seconds".into(),
        serde_json::Value::from(interval),
    );
    bool_field!(
        "channel_monitor_hide_throughput",
        !is_false(values.get("channel_monitor_hide_throughput"))
    );
    bool_field!("channel_monitor_show_quota");
    bool_field!(
        "channel_monitor_hide_user_ranking",
        is_relaxed_true(values.get("channel_monitor_hide_user_ranking"))
    );
    bool_field!("available_channels_enabled");
    bool_field!(
        "subscription_enabled",
        !is_false(values.get("subscription_enabled"))
    );
    bool_field!("model_plaza_enabled");
    bool_field!("model_plaza_require_auth");
    bool_field!("plugin_management_enabled");
    bool_field!("affiliate_enabled");
    bool_field!("risk_control_enabled");
    bool_field!("allow_user_view_error_requests");
    serde_json::Value::Object(out)
}
pub(super) async fn read_public(State(state): State<Arc<AppState>>) -> Response {
    let Some(panel) = state.panel.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"code":503,"reason":"SERVICE_UNAVAILABLE","message":"service temporarily unavailable"})),
        )
            .into_response();
    };
    let repository = match panel.store.settings(SettingsLimits::default()) {
        Ok(repository) => repository,
        Err(_) => return unavailable(),
    };
    let values = match repository.get_many(KEYS).await {
        Ok(values) => values,
        Err(_) => return unavailable(),
    };
    let utc_offset = match panel.store.server_utc_offset().await {
        Ok(offset) => offset,
        Err(_) => return unavailable(),
    };
    let data = project(panel, &values, utc_offset);
    (
        StatusCode::OK,
        Json(serde_json::json!({"code":0,"message":"success","data":data})),
    )
        .into_response()
}
