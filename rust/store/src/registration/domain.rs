//! Registrable domains for the Go-compatible signup quota, not DNS resolution.

/// Input is already lowercased and stripped of trailing root dots.
pub(super) fn registrable_domain(domain: &str) -> &str {
    // Go's x/net/publicsuffix treats IP literals as their own suffix and
    // EffectiveTLDPlusOne rejects empty labels. The caller keeps the full input.
    if domain.parse::<std::net::IpAddr>().is_ok()
        || domain.starts_with('.')
        || domain.contains("..")
    {
        return domain;
    }
    if domain.is_ascii() {
        return psl::domain_str(domain).unwrap_or(domain);
    }

    // x/net indexes ASCII rules, including punycode, but does not IDNA-encode
    // the input. The Rust list also matches literal Unicode rules. Mask just the
    // non-ASCII bytes for lookup, keeping every label boundary and wildcard.
    let mut lookup = domain.as_bytes().to_vec();
    for byte in &mut lookup {
        if !byte.is_ascii() {
            *byte = b'!';
        }
    }
    match psl::domain(&lookup) {
        Some(root) => &domain[domain.len() - root.as_bytes().len()..],
        None => domain,
    }
}
