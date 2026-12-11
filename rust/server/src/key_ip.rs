//! Direct-peer API-key access control. Never trust client-supplied IP headers.
use std::net::IpAddr;

pub(super) enum Network {
    V4 { address: u32, mask: u32 },
    V6 { address: u128, mask: u128 },
}

impl Network {
    pub(super) fn parse(value: &str) -> Option<Self> {
        let (ip, prefix) = match value.split_once('/') {
            Some((ip, text)) => {
                if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (ip, Some(text.parse::<u32>().ok()?))
            }
            None => (value, None),
        };
        match ip.parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) => Self::v4(u32::from(ip), prefix.unwrap_or(32)),
            IpAddr::V6(ip) => {
                let prefix = prefix.unwrap_or(128);
                if prefix > 128 {
                    return None;
                }
                if prefix >= 96
                    && let Some(mapped) = ip.to_ipv4_mapped()
                {
                    return Self::v4(u32::from(mapped), prefix - 96);
                }
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                Some(Self::V6 {
                    address: u128::from(ip) & mask,
                    mask,
                })
            }
        }
    }

    fn v4(ip: u32, prefix: u32) -> Option<Self> {
        if prefix > 32 {
            return None;
        }
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        Some(Self::V4 {
            address: ip & mask,
            mask,
        })
    }

    fn contains(&self, peer: IpAddr) -> bool {
        match (self, peer.to_canonical()) {
            (Self::V4 { address, mask }, IpAddr::V4(ip)) => (u32::from(ip) & mask) == *address,
            (Self::V6 { address, mask }, IpAddr::V6(ip)) => (u128::from(ip) & mask) == *address,
            _ => false,
        }
    }
}

pub(super) fn valid_rules(rules: &[String]) -> bool {
    rules
        .iter()
        .all(|value| !value.trim().is_empty() && Network::parse(value.trim()).is_some())
}

pub(super) fn permits(
    peer: Option<IpAddr>,
    whitelist: Option<&str>,
    blacklist: Option<&str>,
) -> bool {
    fn evaluate(peer: Option<IpAddr>, raw: Option<&str>) -> Option<(bool, bool)> {
        let Some(raw) = raw else {
            return Some((false, false));
        };
        let list = serde_json::from_str::<Option<Vec<String>>>(raw)
            .ok()?
            .unwrap_or_default();
        if list.is_empty() {
            return Some((false, false));
        }
        let peer = peer?;
        let mut matched = false;
        // Older Go rows may contain surrounding whitespace. Malformed stored
        // rules (especially blacklists) fail closed rather than weakening ACLs.
        for value in list {
            matched |= Network::parse(value.trim())?.contains(peer);
        }
        Some((true, matched))
    }
    matches!(evaluate(peer, blacklist), Some((_, false)))
        && matches!(evaluate(peer, whitelist), Some((false, _) | (true, true)))
}
