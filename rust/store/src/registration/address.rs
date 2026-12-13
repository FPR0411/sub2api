//! Shared mailbox policy for the HTTP preflight and the transactional fixture.
use super::registration_inbox;
use crate::settings::SettingsValues;

#[derive(Debug)]
pub enum AddressError {
    Blocked,
    Malformed,
}

pub fn normalize_registration_suffixes(items: impl Iterator<Item = String>) -> Vec<String> {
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
/// Return the unmatched allowlist for the caller to enforce its quota policy.
pub fn unmet_suffix_allowlist(
    settings: &SettingsValues,
    email: &str,
) -> Result<Option<Vec<String>>, AddressError> {
    let string_list = |key| -> Result<Vec<String>, AddressError> {
        let value = settings.get(key).unwrap_or_default().trim();
        if value.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str::<Option<Vec<String>>>(value)
            .map(Option::unwrap_or_default)
            .map_err(|_| AddressError::Malformed)
    };
    let inbox = registration_inbox(email);
    if string_list("registration_email_blacklist")?
        .iter()
        .any(|blocked| registration_inbox(blocked) == inbox)
    {
        return Err(AddressError::Blocked);
    }
    let raw = string_list("registration_email_suffix_whitelist")?;
    if raw.is_empty() {
        return Ok(None);
    }
    let whitelist = normalize_registration_suffixes(raw.into_iter());
    if whitelist.is_empty() {
        // Malformed non-empty policy must never silently open registration.
        return Err(AddressError::Malformed);
    }
    let domain = email
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    if whitelist.iter().any(|suffix| {
        if let Some(base) = suffix.strip_prefix("*.") {
            return domain == base
                || domain
                    .strip_suffix(base)
                    .is_some_and(|prefix| prefix.ends_with('.'));
        }
        suffix.strip_prefix('@') == Some(domain.as_str())
    }) {
        return Ok(None);
    }
    Ok(Some(whitelist))
}
