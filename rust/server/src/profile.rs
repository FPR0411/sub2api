//! Pure source-compatible user profile projection. No I/O or authentication.
//! Raw identity/metadata/credentials are never generically serialized.
use chrono::{DateTime, Datelike, Utc};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};
use sub2api_store::{
    identity::{Identity, MAX_ALLOWED_GROUPS, MAX_IDENTITY_FIELD_BYTES},
    profile::{
        MAX_AVATAR_URL_BYTES, MAX_PROFILE_FIELD_BYTES, MAX_PROFILE_IDENTITIES,
        MAX_PROFILE_METADATA_BYTES, MAX_PROFILE_TOTAL_BYTES, ProfileExtras, StoredAuthIdentity,
    },
};

pub const BINDING_SETTING_KEYS: &[&str] = &[
    "linuxdo_connect_enabled",
    "oidc_connect_enabled",
    "wechat_connect_enabled",
    "wechat_connect_open_enabled",
    "wechat_connect_mp_enabled",
    "wechat_connect_mobile_enabled",
    "wechat_connect_mode",
    "dingtalk_connect_enabled",
];
const PROVIDERS: [&str; 5] = ["email", "linuxdo", "oidc", "wechat", "dingtalk"];
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
#[derive(Debug, thiserror::Error)]
pub enum ProfileProjectionError {
    #[error("stored profile data invalid")]
    InvalidData,
    #[error("profile resource limit exceeded")]
    DataLimit,
}
type Result<T> = std::result::Result<T, ProfileProjectionError>;
/// Render the existing user/profile payload. `Some(run_mode)` adds the auth/me
/// field, while None omits it. Resource errors never produce partial profiles.
/// Decimal storage strings intentionally become Go-compatible float64 numbers at
/// this DTO boundary; exact persistence strings remain untouched in the store.
pub fn project(
    user: &Identity,
    extras: &ProfileExtras,
    binding_settings: &BTreeMap<String, String>,
    run_mode: Option<&str>,
) -> Result<Value> {
    validate_inputs(user, extras, binding_settings, run_mode)?;
    let records = extras
        .identities
        .iter()
        .map(|record| {
            let value: Value = serde_json::from_str(&record.metadata_json)
                .map_err(|_| ProfileProjectionError::InvalidData)?;
            let metadata = match value {
                Value::Object(m) => m,
                Value::Null => Map::new(),
                _ => return Err(ProfileProjectionError::InvalidData),
            };
            Ok(Record {
                raw: record,
                metadata,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut summaries = PROVIDERS
        .iter()
        .map(|p| summary(p, user, &records, extras))
        .collect::<Result<Vec<_>>>()?;
    apply_availability(&mut summaries, binding_settings);
    let mut identities = Map::new();
    for summary in &summaries {
        identities.insert(summary.provider.into(), summary.json()?);
    }
    let avatar_url = extras.avatar.as_ref().map_or("", |a| a.url.as_str());
    let mut dto = shallow(user)?;
    let out = dto.as_object_mut().expect("shallow user is an object");
    let Value::Object(bindings) = json!({
        "identities":identities,"auth_bindings":identities,"identity_bindings":identities,
        "email_bound":summaries[0].bound,"linuxdo_bound":summaries[1].bound,
        "oidc_bound":summaries[2].bound,"wechat_bound":summaries[3].bound,"dingtalk_bound":summaries[4].bound,
    }) else {
        unreachable!("bindings literal is an object")
    };
    out.extend(bindings);
    if !avatar_url.is_empty() {
        out.insert("avatar_url".into(), json!(avatar_url));
    }
    let avatar_source = summaries[1..].iter().find(|s| {
        s.bound && !trim(avatar_url).is_empty() && trim(avatar_url) == trim(&s.avatar_url)
    });
    let username_source = summaries[1..].iter().find(|s| {
        s.bound && !trim(&user.username).is_empty() && trim(&user.username) == trim(&s.display_name)
    });
    let mut sources = Map::new();
    if let Some(source) = avatar_source {
        let value = json!({"provider":source.provider,"source":source.provider});
        out.insert("avatar_source".into(), value.clone());
        sources.insert("avatar".into(), value);
    }
    if let Some(source) = username_source {
        let value = json!({"provider":source.provider,"source":source.provider});
        for key in ["username", "display_name", "nickname"] {
            out.insert(format!("{key}_source"), value.clone());
            sources.insert(key.into(), value.clone());
        }
    }
    if !sources.is_empty() {
        out.insert("profile_sources".into(), Value::Object(sources));
    }
    if let Some(mode) = run_mode {
        out.insert("run_mode".into(), json!(mode));
    }
    if serde_json::to_vec(&dto)
        .map_err(|_| ProfileProjectionError::InvalidData)?
        .len()
        > MAX_OUTPUT_BYTES
    {
        return Err(ProfileProjectionError::DataLimit);
    }
    Ok(dto)
}
pub(super) fn shallow(user: &Identity) -> Result<Value> {
    let mut dto = json!({
        "id":user.id,"email":user.email,"username":user.username,"role":user.role,
        "balance":number(&user.balance)?,"frozen_balance":number(&user.frozen_balance)?,
        "concurrency":user.concurrency,"status":user.status,
        "allowed_groups":if user.allowed_groups.is_empty(){Value::Null}else{json!(user.allowed_groups)},
        "created_at":timestamp(user.created_at)?,"updated_at":timestamp(user.updated_at)?,
        "balance_notify_enabled":user.balance_notify_enabled,
        "balance_notify_threshold_type":user.balance_notify_threshold_type,
        "balance_notify_threshold":user.balance_notify_threshold.as_ref().map(|v|number(v)).transpose()?,
        "balance_notify_extra_emails":notify_emails(&user.balance_notify_extra_emails),
        "total_recharged":number(&user.total_recharged)?,"rpm_limit":user.rpm_limit,
    });
    let out = dto.as_object_mut().expect("object literal");
    for (key, time) in [
        ("last_active_at", user.last_active_at),
        ("deleted_at", user.deleted_at),
    ] {
        if let Some(time) = time {
            out.insert(key.into(), json!(timestamp(time)?));
        }
    }
    Ok(dto)
}

fn trim(s: &str) -> &str {
    s.trim_matches(char::is_whitespace)
}
fn reserved(email: &str) -> bool {
    let normalized = sub2api_auth::normalize_email(email);
    [
        "@linuxdo-connect.invalid",
        "@oidc-connect.invalid",
        "@wechat-connect.invalid",
        "@dingtalk-connect.invalid",
    ]
    .iter()
    .any(|domain| normalized.ends_with(domain))
}
fn number(s: &str) -> Result<Value> {
    let n = s
        .parse::<f64>()
        .map_err(|_| ProfileProjectionError::InvalidData)?;
    serde_json::Number::from_f64(n)
        .map(Value::Number)
        .ok_or(ProfileProjectionError::InvalidData)
}
fn timestamp(time: SystemTime) -> Result<String> {
    let nanos = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    let seconds = i64::try_from(nanos.div_euclid(1_000_000_000))
        .map_err(|_| ProfileProjectionError::InvalidData)?;
    let sub = nanos.rem_euclid(1_000_000_000) as u32;
    let dt =
        DateTime::<Utc>::from_timestamp(seconds, sub).ok_or(ProfileProjectionError::InvalidData)?;
    if !(0..=9999).contains(&dt.year()) {
        return Err(ProfileProjectionError::InvalidData);
    }
    let mut value = dt.format("%Y-%m-%dT%H:%M:%S").to_string();
    if sub != 0 {
        value.push('.');
        value.push_str(format!("{sub:09}").trim_end_matches('0'));
    }
    value.push('Z');
    Ok(value)
}
fn zero_time(time: SystemTime) -> bool {
    UNIX_EPOCH
        .duration_since(time)
        .is_ok_and(|d| d.as_secs() == 62_135_596_800 && d.subsec_nanos() == 0)
}
struct Record<'a> {
    raw: &'a StoredAuthIdentity,
    metadata: Map<String, Value>,
}
impl Record<'_> {
    fn first(&self, keys: &[&str]) -> String {
        keys.iter()
            .filter_map(|k| self.metadata.get(*k).and_then(Value::as_str))
            .map(trim)
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .into()
    }
    fn sort_time(&self) -> SystemTime {
        self.raw
            .verified_at
            .filter(|t| !zero_time(*t))
            .unwrap_or_else(|| {
                if !zero_time(self.raw.updated_at) {
                    self.raw.updated_at
                } else {
                    self.raw.created_at
                }
            })
    }
}
struct Summary {
    provider: &'static str,
    bound: bool,
    count: usize,
    display_name: String,
    avatar_url: String,
    hint: String,
    key: String,
    verified: Option<SystemTime>,
    bind_path: String,
    can_bind: bool,
    can_unbind: bool,
    note_key: &'static str,
    note: &'static str,
}
impl Summary {
    fn new(provider: &'static str) -> Self {
        Self {
            provider,
            bound: false,
            count: 0,
            display_name: String::new(),
            avatar_url: String::new(),
            hint: String::new(),
            key: String::new(),
            verified: None,
            bind_path: String::new(),
            can_bind: false,
            can_unbind: false,
            note_key: "",
            note: "",
        }
    }
    fn json(&self) -> Result<Value> {
        let mut v = json!({"provider":self.provider,"bound":self.bound,"bound_count":self.count,"can_bind":self.can_bind,"can_unbind":self.can_unbind});
        let out = v.as_object_mut().expect("object literal");
        for (k, s) in [
            ("display_name", self.display_name.as_str()),
            ("subject_hint", &self.hint),
            ("provider_key", &self.key),
            ("bind_start_path", &self.bind_path),
            ("note_key", self.note_key),
            ("note", self.note),
        ] {
            if !s.is_empty() {
                out.insert(k.into(), json!(s));
            }
        }
        if let Some(time) = self.verified {
            out.insert("verified_at".into(), json!(timestamp(time)?));
        }
        Ok(v)
    }
}
fn matching<'a>(provider: &str, records: &'a [Record<'a>]) -> Vec<&'a Record<'a>> {
    // For these ASCII provider names, Unicode lowercase preserves Go EqualFold's
    // Kelvin-sign case (dingtalK) without accepting dotted/dotless-I variants.
    records
        .iter()
        .filter(|r| trim(&r.raw.provider_type).to_lowercase() == provider)
        .collect()
}
pub(super) fn third_party_provider(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_lowercase();
    PROVIDERS[1..]
        .iter()
        .copied()
        .find(|name| *name == normalized)
}

// Both the profile hint and the explicit preparation endpoint point to a
// local GET, not directly to a third party. Never decode the inner path.
pub(super) fn bind_start_path(provider: &str, redirect: &str) -> Option<String> {
    let redirect = match redirect.trim() {
        "" => "/settings/profile",
        path => path,
    };
    // Backslashes and control characters can change the browser's view of
    // the authority. Reject them even though the Go preparer only checks '/'.
    if redirect.len() > 2048
        || !redirect.starts_with('/')
        || redirect.starts_with("//")
        || redirect.contains('\\')
        || redirect.chars().any(|ch| ch.is_ascii_control())
    {
        return None;
    }
    // Go url.QueryEscape differs from HTML form serialization on '*' and '~'.
    let encoded = form_urlencoded::byte_serialize(redirect.as_bytes())
        .collect::<String>()
        .replace('*', "%2A")
        .replace("%7E", "~");
    Some(format!(
        "/api/v1/auth/oauth/{provider}/bind/start?intent=bind_current_user&redirect={encoded}"
    ))
}

fn summary(
    provider: &'static str,
    user: &Identity,
    records: &[Record<'_>],
    extras: &ProfileExtras,
) -> Result<Summary> {
    let mut s = Summary::new(provider);
    let mut filtered = matching(provider, records);
    filtered.sort_by(|a, b| {
        b.sort_time()
            .cmp(&a.sort_time())
            .then_with(|| trim(&a.raw.provider_key).cmp(trim(&b.raw.provider_key)))
    });
    if provider == "email" {
        s.note_key = "profile.authBindings.notes.emailManagedFromProfile";
        s.note = "Primary account email is managed from the profile form.";
        if let Some(primary) = filtered.first() {
            let mut email = primary.first(&["email"]);
            if email.is_empty() {
                email = trim(&primary.raw.provider_subject).into();
            }
            if email.is_empty() || reserved(&email) {
                email = trim(&user.email).into();
            }
            if email.is_empty() || reserved(&email) {
                email = trim(&primary.raw.provider_key).into();
            }
            s.bound = true;
            s.count = filtered.len();
            s.display_name = email.clone();
            s.hint = mask_email(&email);
            s.key = trim(&primary.raw.provider_key).into();
            s.verified = primary.raw.verified_at;
        } else if !trim(&user.email).is_empty() && !reserved(&user.email) {
            s.bound = true;
            s.count = 1;
            s.display_name = trim(&user.email).into();
            s.hint = mask_email(&s.display_name);
            s.key = "email".into();
        }
    } else if let Some(primary) = filtered.first() {
        s.bound = true;
        s.count = filtered.len();
        s.display_name = primary.first(&[
            "display_name",
            "suggested_display_name",
            "username",
            "name",
            "nickname",
            "email",
        ]);
        if s.display_name.is_empty() {
            s.display_name = trim(&primary.raw.provider_subject).into();
        }
        if s.display_name.is_empty() {
            s.display_name = trim(&primary.raw.provider_type).into();
        }
        s.avatar_url = primary.first(&["avatar_url", "suggested_avatar_url", "headimgurl"]);
        s.hint = mask_opaque(&primary.raw.provider_subject);
        s.key = trim(&primary.raw.provider_key).into();
        s.verified = primary.raw.verified_at;
        s.can_unbind = extras.can_unbind(user, provider);
        if s.can_unbind {
            s.note_key = "profile.authBindings.notes.canUnbind";
            s.note = "You can unbind this sign-in method.";
        } else {
            s.note_key = "profile.authBindings.notes.bindAnotherBeforeUnbind";
            s.note = "Bind another sign-in method before unbinding.";
        }
    } else {
        s.can_bind = true;
        s.bind_path = bind_start_path(provider, "").ok_or(ProfileProjectionError::InvalidData)?;
    }
    Ok(s)
}
fn mask_email(email: &str) -> String {
    let email = trim(email);
    match email.split_once('@') {
        Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
            let chars: Vec<char> = local.chars().collect();
            if chars.len() == 1 {
                format!("{}***@{domain}", chars[0])
            } else {
                format!("{}***{}@{domain}", chars[0], chars[chars.len() - 1])
            }
        }
        _ => mask_opaque(email),
    }
}
fn mask_opaque(value: &str) -> String {
    let chars: Vec<char> = trim(value).chars().collect();
    let collect = |c: &[char]| c.iter().collect::<String>();
    match chars.len() {
        0 => String::new(),
        1..=4 => format!("{}***", chars[0]),
        5..=8 => format!("{}***{}", collect(&chars[..2]), chars[chars.len() - 1]),
        n => format!("{}***{}", collect(&chars[..3]), collect(&chars[n - 3..])),
    }
}
fn apply_availability(summaries: &mut [Summary], settings: &BTreeMap<String, String>) {
    for s in summaries.iter_mut().skip(1) {
        let key = format!("{}_connect_enabled", s.provider);
        let Some(raw) = settings.get(&key).filter(|s| !trim(s).is_empty()) else {
            continue;
        };
        let mut disable = raw != "true";
        if !disable && s.provider == "wechat" {
            let keys = [
                "wechat_connect_open_enabled",
                "wechat_connect_mp_enabled",
                "wechat_connect_mobile_enabled",
            ];
            let configured = keys
                .iter()
                .any(|k| settings.get(*k).is_some_and(|s| !trim(s).is_empty()));
            let (open, mp) = if configured {
                (
                    settings.get(keys[0]).is_some_and(|s| trim(s) == "true"),
                    settings.get(keys[1]).is_some_and(|s| trim(s) == "true"),
                )
            } else {
                let mode = settings.get("wechat_connect_mode").map_or("", |s| trim(s));
                match mode.to_lowercase().as_str() {
                    "mp" => (false, true),
                    "mobile" => (false, false),
                    _ => (true, false),
                }
            };
            disable = !open && !mp;
        }
        if disable && !s.bound {
            s.can_bind = false;
            s.bind_path.clear();
        }
    }
}
// Go ParseNotifyEmails is deliberately forgiving: malformed legacy JSON -> nil,
// old strings are trimmed and unverified, new objects retain exact email text.
fn notify_emails(raw: &str) -> Value {
    let raw = trim(raw);
    if raw.is_empty() || raw == "[]" {
        return Value::Null;
    }
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return Value::Null;
    };
    if value.is_null() {
        return json!([]);
    }
    let Some(arr) = value.as_array() else {
        return Value::Null;
    };
    if !arr.is_empty() && !arr[0].is_string() {
        let mut result = Vec::new();
        let mut valid = true;
        for v in arr {
            if v.is_null() {
                result.push(json!({"email":"","disabled":false,"verified":false}));
                continue;
            }
            let Some(m) = v.as_object() else {
                valid = false;
                break;
            };
            let email = match m.get("email") {
                None | Some(Value::Null) => "",
                Some(Value::String(s)) => s,
                _ => {
                    valid = false;
                    break;
                }
            };
            let flag = |key| match m.get(key) {
                None | Some(Value::Null) => Some(false),
                Some(Value::Bool(b)) => Some(*b),
                _ => None,
            };
            let (Some(disabled), Some(verified)) = (flag("disabled"), flag("verified")) else {
                valid = false;
                break;
            };
            result.push(json!({"email":email,"disabled":disabled,"verified":verified}));
        }
        if valid {
            return json!(result);
        }
    }
    let mut result = Vec::new();
    for v in arr {
        let email = match v {
            Value::String(s) => trim(s),
            Value::Null => "",
            _ => return Value::Null,
        };
        if !email.is_empty() {
            result.push(json!({"email":email,"disabled":false,"verified":false}));
        }
    }
    json!(result)
}
fn validate_inputs(
    user: &Identity,
    extras: &ProfileExtras,
    settings: &BTreeMap<String, String>,
    mode: Option<&str>,
) -> Result<()> {
    if user.allowed_groups.len() > MAX_ALLOWED_GROUPS
        || extras.identities.len() > MAX_PROFILE_IDENTITIES
    {
        return Err(ProfileProjectionError::DataLimit);
    }
    let fields = [
        user.email.as_str(),
        &user.username,
        &user.role,
        &user.status,
        &user.balance,
        &user.frozen_balance,
        &user.total_recharged,
        &user.signup_source,
        &user.balance_notify_threshold_type,
        &user.balance_notify_extra_emails,
    ];
    if fields.iter().any(|s| s.len() > MAX_IDENTITY_FIELD_BYTES)
        || user
            .balance_notify_threshold
            .as_ref()
            .is_some_and(|s| s.len() > MAX_IDENTITY_FIELD_BYTES)
        || mode.is_some_and(|s| s.len() > MAX_IDENTITY_FIELD_BYTES)
    {
        return Err(ProfileProjectionError::DataLimit);
    }
    let mut total = 0usize;
    let mut add = |s: &str, cap: usize| -> Result<()> {
        if s.len() > cap {
            return Err(ProfileProjectionError::DataLimit);
        }
        total = total
            .checked_add(s.len())
            .ok_or(ProfileProjectionError::DataLimit)?;
        if total > MAX_PROFILE_TOTAL_BYTES {
            return Err(ProfileProjectionError::DataLimit);
        }
        Ok(())
    };
    if let Some(a) = &extras.avatar {
        for s in [
            &a.storage_provider,
            &a.storage_key,
            &a.content_type,
            &a.sha256,
        ] {
            add(s, MAX_PROFILE_FIELD_BYTES)?;
        }
        add(&a.url, MAX_AVATAR_URL_BYTES)?;
    }
    for r in &extras.identities {
        for s in [&r.provider_type, &r.provider_key, &r.provider_subject] {
            add(s, MAX_PROFILE_FIELD_BYTES)?;
        }
        if let Some(issuer) = &r.issuer {
            add(issuer, MAX_PROFILE_FIELD_BYTES)?;
        }
        add(&r.metadata_json, MAX_PROFILE_METADATA_BYTES)?;
    }
    // Only these eight real setting values participate in projection; unrelated
    // repository values (possibly secrets) are not cloned or serialized.
    for key in BINDING_SETTING_KEYS {
        if settings
            .get(*key)
            .is_some_and(|s| s.len() > 4 * 1024 * 1024)
        {
            return Err(ProfileProjectionError::DataLimit);
        }
    }
    Ok(())
}
