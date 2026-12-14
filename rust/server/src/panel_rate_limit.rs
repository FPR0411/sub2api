use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(60);
const MAX_COUNTERS: usize = 16_384;
const MAX_RPM: i64 = 100_000;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) enum Scope {
    Global,
    Heavy,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Settings {
    enabled: bool,
    user_rpm: i64,
    heavy_rpm: i64,
    exempt_admin: bool,
    public_ip_rpm: i64,
}

impl Settings {
    fn from_setting(raw: Option<&str>) -> Self {
        if let Some(parsed) = raw.and_then(|text| serde_json::from_str::<Option<Self>>(text).ok()) {
            return parsed.unwrap_or_default();
        }
        Self {
            enabled: true,
            user_rpm: 240,
            heavy_rpm: 60,
            exempt_admin: true,
            public_ip_rpm: 300,
        }
    }
}

struct Counter {
    until: Instant,
    requests: i64,
}

/// Process-local counters for the loopback-only panel.
#[derive(Default)]
pub(super) struct PanelRateLimiter(Mutex<HashMap<Bucket, Counter>>);

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Bucket {
    User(i64, Scope),
    Public(std::net::IpAddr),
}

impl PanelRateLimiter {
    pub(super) fn check(
        &self,
        user_id: i64,
        is_admin: bool,
        scope: Scope,
        settings: Option<&str>,
    ) -> Result<(), Duration> {
        let settings = Settings::from_setting(settings);
        if !settings.enabled || (is_admin && settings.exempt_admin) {
            return Ok(());
        }
        let mut counters = self.0.lock().expect("panel rate limiter lock");
        let now = Instant::now();
        Self::charge(
            &mut counters,
            Bucket::User(user_id, Scope::Global),
            settings.user_rpm,
            now,
        )?;
        if scope == Scope::Heavy {
            Self::charge(
                &mut counters,
                Bucket::User(user_id, Scope::Heavy),
                settings.heavy_rpm,
                now,
            )?;
        }
        Ok(())
    }

    fn charge(
        counters: &mut HashMap<Bucket, Counter>,
        key: Bucket,
        rpm: i64,
        now: Instant,
    ) -> Result<(), Duration> {
        let limit = rpm.min(MAX_RPM);
        if limit <= 0 {
            return Ok(());
        }
        if counters.len() >= MAX_COUNTERS && !counters.contains_key(&key) {
            counters.retain(|_, counter| now < counter.until);
            if counters.len() >= MAX_COUNTERS {
                let earliest = counters.values().map(|counter| counter.until).min();
                return Err(earliest.map_or(WINDOW, |until| until.saturating_duration_since(now)));
            }
        }
        let new_window = || Counter {
            until: now + WINDOW,
            requests: 0,
        };
        let counter = counters.entry(key).or_insert_with(new_window);
        if now >= counter.until {
            *counter = new_window();
        }
        if counter.requests >= limit {
            return Err(counter.until.saturating_duration_since(now));
        }
        counter.requests += 1;
        Ok(())
    }
}

impl PanelRateLimiter {
    pub(super) fn check_public(
        &self,
        ip: std::net::IpAddr,
        raw: Option<&str>,
    ) -> Result<(), Duration> {
        let ip = ip.to_canonical();
        if ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unspecified()
            || match ip {
                std::net::IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_broadcast(),
                std::net::IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
            }
        {
            return Ok(());
        }
        let settings = Settings::from_setting(raw);
        if !settings.enabled {
            return Ok(());
        }
        let mut counters = self.0.lock().map_err(|_| WINDOW)?;
        Self::charge(
            &mut counters,
            Bucket::Public(ip),
            settings.public_ip_rpm,
            Instant::now(),
        )
    }
}
#[test]
fn public_ip_buckets_have_their_own_budget() {
    let limiter = PanelRateLimiter::default();
    let first = "203.0.113.5".parse().unwrap();
    let second = "2001:db8::1".parse().unwrap();
    let settings = Some(r#"{"enabled":true,"public_ip_rpm":1,"user_rpm":1,"exempt_admin":true}"#);
    limiter.check_public(first, settings).unwrap();
    assert!(limiter.check_public(first, settings).is_err());
    limiter.check_public(second, settings).unwrap();
    limiter.check(1, false, Scope::Global, settings).unwrap();
    limiter
        .check_public(first, Some(r#"{"enabled":true,"public_ip_rpm":0}"#))
        .unwrap();
}

#[test]
fn local_peers_are_not_public_clients() {
    let limiter = PanelRateLimiter::default();
    for address in [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "::ffff:127.0.0.1",
        "fe80::1",
        "fc01::1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        for _ in 0..2 {
            limiter
                .check_public(
                    address.parse().unwrap(),
                    Some(r#"{"enabled":true,"public_ip_rpm":1}"#),
                )
                .unwrap();
        }
    }
}
