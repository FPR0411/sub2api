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
    #[serde(rename = "public_ip_rpm")]
    _public_ip_rpm: i64,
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
            _public_ip_rpm: 300,
        }
    }
}

struct Counter {
    until: Instant,
    requests: i64,
}

/// Process-local counters for the loopback-only panel.
#[derive(Default)]
pub(super) struct PanelRateLimiter(Mutex<HashMap<(i64, Scope), Counter>>);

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
            (user_id, Scope::Global),
            settings.user_rpm,
            now,
        )?;
        if scope == Scope::Heavy {
            Self::charge(
                &mut counters,
                (user_id, Scope::Heavy),
                settings.heavy_rpm,
                now,
            )?;
        }
        Ok(())
    }

    fn charge(
        counters: &mut HashMap<(i64, Scope), Counter>,
        key: (i64, Scope),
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
