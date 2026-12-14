use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    pub listen: SocketAddr,
    pub relay_mode: RelayMode,
    pub api_keys: Vec<String>,
    pub upstream_base_url: Option<String>,
    pub upstream_api_key: Option<String>,
    pub limits: Limits,
    pub panel: Option<PanelConfig>,
    pub linuxdo_connect: LinuxDoConnect,
    pub timezone: String,
}

/// No outbound OAuth requests unless a local simulation is explicitly chosen.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MockTokenAuth {
    ClientSecretPost,
    ClientSecretBasic,
    None,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinuxDoConnect {
    pub authorize_url: String,
    pub scopes: String,
    pub use_pkce: bool,
    pub local_token_mock: Option<MockTokenAuth>,
    pub local_userinfo_mock: bool,
    /// In-process fixture switch only. A runtime JSON file cannot enable writes.
    #[serde(skip)]
    pub local_pending_fixture: bool,
    /// Separate opt-in for completing synthetic logins in integration tests only.
    #[serde(skip)]
    pub local_login_fixture: bool,
    /// Permit synthetic password checks and rollback-only adoption, never token issuance.
    #[serde(skip)]
    pub local_bind_login_fixture: bool,
    /// Additional opt-in for committing a synthetic password binding.
    #[serde(skip)]
    pub local_bind_completion_fixture: bool,
    /// Only a test owning both the login fixture and SMTP capture can opt in.
    #[serde(skip)]
    pub local_signup_fixture: bool,
    /// An in-process test may pin the ephemeral listener it owns. No runtime
    /// JSON or database setting can opt a pending session into email delivery.
    #[serde(skip)]
    pub local_mail_capture: Option<SocketAddr>,
}
const LINUXDO_AUTHORIZE: &str = "https://connect.linux.do/oauth2/authorize";
impl Default for LinuxDoConnect {
    fn default() -> Self {
        Self {
            authorize_url: LINUXDO_AUTHORIZE.into(),
            scopes: "user".into(),
            use_pkce: false,
            local_token_mock: None,
            local_userinfo_mock: false,
            local_pending_fixture: false,
            local_login_fixture: false,
            local_bind_login_fixture: false,
            local_bind_completion_fixture: false,
            local_signup_fixture: false,
            local_mail_capture: None,
        }
    }
}
impl LinuxDoConnect {
    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = ConfigError("invalid LinuxDo authorization settings");
        if self.scopes.len() > 512 || self.scopes.chars().any(char::is_control) {
            return Err(invalid);
        }
        if self.local_userinfo_mock && self.local_token_mock.is_none() {
            return Err(invalid);
        }
        if self.local_token_mock.is_some() {
            let Some(url) = oauth_url(&self.authorize_url) else {
                return Err(invalid);
            };
            if url.scheme() != "http"
                || !numeric_loopback(&url)
                || !url.port().is_some_and(|port| port >= 1024)
                || url.query().is_some()
                || !matches!(url.path(), "/authorize" | "/oauth2/authorize")
                || url.as_str() != self.authorize_url
            {
                return Err(invalid);
            }
            return Ok(());
        }
        if self.authorize_url == LINUXDO_AUTHORIZE {
            return Ok(());
        }
        let Some(url) = oauth_url(&self.authorize_url) else {
            return Err(invalid);
        };
        // Fixed query parameters on a local mock may select a tenant, but
        // must not transmit secrets or inject an unrelated PKCE challenge.
        if !numeric_loopback(&url)
            || url.query_pairs().any(|(name, _)| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "client_secret"
                        | "access_token"
                        | "refresh_token"
                        | "id_token"
                        | "code"
                        | "code_verifier"
                        | "code_challenge"
                        | "code_challenge_method"
                )
            })
        {
            return Err(invalid);
        }
        Ok(())
    }
}
fn numeric_loopback(url: &reqwest::Url) -> bool {
    url.host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
}
pub(crate) fn oauth_url(raw: &str) -> Option<reqwest::Url> {
    if raw.len() > 2048
        || raw.contains('\\')
        || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let url = reqwest::Url::parse(raw).ok()?;
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (url.scheme() == "http" && numeric_loopback(&url)))
    {
        return None;
    }
    Some(url)
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    #[default]
    Disabled,
    /// Only connects local loopback mocks. Never use to bypass usage accounting.
    LocalMock,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_concurrent_requests: usize,
    pub max_request_bytes: usize,
    pub request_budget_bytes: usize,
    pub max_response_bytes: usize,
    pub response_budget_bytes: usize,
    pub max_stream_chunk_bytes: usize,
    pub header_timeout_seconds: u64,
    pub request_body_timeout_seconds: u64,
    pub stream_idle_timeout_seconds: u64,
    pub total_timeout_seconds: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".parse().unwrap(),
            relay_mode: RelayMode::Disabled,
            api_keys: Vec::new(),
            upstream_base_url: None,
            upstream_api_key: None,
            limits: Limits::default(),
            panel: None,
            linuxdo_connect: LinuxDoConnect::default(),
            timezone: sub2api_store::DEFAULT_SERVER_TIMEZONE.to_owned(),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_concurrent_requests: 16,
            max_request_bytes: 8 * 1024 * 1024,
            request_budget_bytes: 32 * 1024 * 1024,
            max_response_bytes: 8 * 1024 * 1024,
            response_budget_bytes: 32 * 1024 * 1024,
            max_stream_chunk_bytes: 1024 * 1024,
            header_timeout_seconds: 30,
            request_body_timeout_seconds: 30,
            stream_idle_timeout_seconds: 60,
            total_timeout_seconds: 1800,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid configuration: {0}")]
pub struct ConfigError(pub &'static str);

pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

impl RuntimeConfig {
    pub fn from_json(data: &[u8]) -> Result<Self, ConfigError> {
        if data.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError("configuration exceeds the 1 MiB size limit"));
        }
        let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
        let config: Self = serde_json::from_slice(data)
            .map_err(|_| ConfigError("malformed JSON or unknown configuration field"))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        sub2api_store::validate_timezone_text(&self.timezone)
            .map_err(|_| ConfigError("invalid server timezone text"))?;
        self.linuxdo_connect.validate()?;
        if self.linuxdo_connect.local_login_fixture && !self.linuxdo_connect.local_pending_fixture {
            return Err(ConfigError(
                "LinuxDo login fixture requires the pending fixture",
            ));
        }
        if self.linuxdo_connect.local_bind_completion_fixture
            && !self.linuxdo_connect.local_bind_login_fixture
        {
            return Err(ConfigError(
                "LinuxDo binding completion requires the bind-login fixture",
            ));
        }
        if self.linuxdo_connect.local_bind_login_fixture
            && !self.linuxdo_connect.local_login_fixture
        {
            return Err(ConfigError(
                "LinuxDo bind-login fixture requires the login fixture",
            ));
        }
        if self.linuxdo_connect.local_signup_fixture
            && (!self.linuxdo_connect.local_login_fixture
                || self.linuxdo_connect.local_mail_capture.is_none())
        {
            return Err(ConfigError(
                "LinuxDo signup fixture requires login and mail capture",
            ));
        }
        if let Some(capture) = self.linuxdo_connect.local_mail_capture
            && (!self.linuxdo_connect.local_pending_fixture
                || capture.ip() != std::net::Ipv4Addr::LOCALHOST
                || capture.port() < 1024)
        {
            return Err(ConfigError(
                "LinuxDo mail capture requires a pending fixture and a loopback test port",
            ));
        }
        if self.linuxdo_connect.local_pending_fixture {
            const FIXTURE_DSN: &str =
                "host=127.0.0.1 port=55432 user=postgres dbname=sub2api_rust_panel_test";
            if !self.linuxdo_connect.local_userinfo_mock
                || std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1")
                || self
                    .panel
                    .as_ref()
                    .is_none_or(|p| p.database_url != FIXTURE_DSN)
            {
                return Err(ConfigError(
                    "LinuxDo pending fixture requires the disposable panel test database",
                ));
            }
        }
        if let Some(panel) = &self.panel {
            if !self.listen.ip().is_loopback() {
                return Err(ConfigError("experimental panel listener must be loopback"));
            }
            panel.open_store()?;
        }
        let l = &self.limits;
        if l.max_concurrent_requests == 0 || l.max_concurrent_requests > 65536 {
            return Err(ConfigError("max_concurrent_requests must be in 1..=65536"));
        }
        if l.max_request_bytes == 0 || l.request_budget_bytes < l.max_request_bytes {
            return Err(ConfigError(
                "request byte limit must be positive and fit the shared budget",
            ));
        }
        if l.max_response_bytes == 0
            || l.max_stream_chunk_bytes == 0
            || l.response_budget_bytes < l.max_response_bytes
            || l.max_stream_chunk_bytes > l.max_response_bytes
        {
            return Err(ConfigError(
                "response and stream chunk limits must be positive",
            ));
        }
        let timeouts = [
            l.header_timeout_seconds,
            l.request_body_timeout_seconds,
            l.stream_idle_timeout_seconds,
            l.total_timeout_seconds,
        ];
        if timeouts.iter().any(|value| *value == 0 || *value > 86400) {
            return Err(ConfigError("timeouts must be in 1..=86400 seconds"));
        }
        if timeouts
            .iter()
            .any(|value| *value > l.total_timeout_seconds)
        {
            return Err(ConfigError(
                "header, body and idle timeouts must not exceed the total timeout",
            ));
        }
        if self.relay_mode == RelayMode::LocalMock
            && (!self.listen.ip().is_loopback()
                || self.api_keys.is_empty()
                || self.upstream_base_url.is_none())
        {
            return Err(ConfigError(
                "local_mock requires a loopback listener, an API key and a loopback upstream",
            ));
        }
        for key in &self.api_keys {
            if key.len() < 24 || key.len() > 4096 || key.bytes().any(|b| !b.is_ascii_graphic()) {
                return Err(ConfigError(
                    "API keys must contain 24..=4096 visible ASCII bytes without whitespace",
                ));
            }
        }
        if let Some(base) = &self.upstream_base_url {
            let url =
                reqwest::Url::parse(base).map_err(|_| ConfigError("upstream URL is invalid"))?;
            if !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(ConfigError(
                    "upstream URL must not contain credentials, a query, or a fragment",
                ));
            }
            let host = url
                .host_str()
                .ok_or(ConfigError("upstream URL must have a host"))?;
            let loopback = host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if self.relay_mode == RelayMode::LocalMock
                && !host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            {
                return Err(ConfigError(
                    "local_mock requires a numeric loopback upstream; remote billable providers are disabled",
                ));
            }
            if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
                return Err(ConfigError(
                    "upstream must use HTTPS, except for local loopback tests",
                ));
            }
        }
        if self.upstream_api_key.as_ref().is_some_and(|token| {
            self.upstream_base_url.is_none()
                || token.is_empty()
                || token.len() > 4096
                || token.bytes().any(|b| !b.is_ascii_graphic())
        }) {
            return Err(ConfigError(
                "upstream token requires a URL and must contain visible ASCII bytes",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_files_reject_unknown_keys_and_invalid_credentials() {
        assert!(RuntimeConfig::from_json(br#"{"api_keeys": []}"#).is_err());
        assert!(RuntimeConfig::from_json(br#"{"api_keys": ["short-private-value"]}"#).is_err());
    }

    #[test]
    fn configuration_size_is_bounded_and_parse_errors_are_redacted() {
        assert!(RuntimeConfig::from_json(&vec![b' '; MAX_CONFIG_BYTES + 1]).is_err());
        let error = RuntimeConfig::from_json(br#"{"api_keys": private-secret}"#)
            .err()
            .expect("malformed JSON must fail");
        assert!(!error.to_string().contains("private-secret"));
    }

    #[test]
    fn utf8_bom_from_windows_editors_is_accepted() {
        assert!(RuntimeConfig::from_json(b"\xef\xbb\xbf{}").is_ok());
    }

    #[test]
    fn default_config_is_safe_and_loopback_only() {
        let c = RuntimeConfig::from_json(b"{}")
            .expect("an empty JSON object must select safe defaults");
        assert!(c.listen.ip().is_loopback());
        assert!(c.validate().is_ok());
        assert!(c.api_keys.is_empty());
        assert!(c.upstream_base_url.is_none());
    }

    #[test]
    fn zero_concurrency_must_be_rejected() {
        let mut c = RuntimeConfig::default();
        c.limits.max_concurrent_requests = 0;
        assert!(
            c.validate().is_err(),
            "unbounded or zero concurrency must not start"
        );
    }

    #[test]
    fn body_limit_cannot_exceed_shared_budget() {
        let mut c = RuntimeConfig::default();
        c.limits.request_budget_bytes = c.limits.max_request_bytes - 1;
        assert!(
            c.validate().is_err(),
            "a request must fit within the shared byte budget"
        );
    }

    #[test]
    fn upstream_credentials_in_url_must_be_rejected() {
        let c = RuntimeConfig {
            upstream_base_url: Some("https://secret:secret@example.com/v1".into()),
            ..RuntimeConfig::default()
        };
        assert!(
            c.validate().is_err(),
            "URL userinfo must not enter request logs"
        );
    }

    #[test]
    fn plain_http_remote_upstream_is_not_silently_allowed() {
        let c = RuntimeConfig {
            upstream_base_url: Some("http://example.com/v1".into()),
            ..RuntimeConfig::default()
        };
        assert!(
            c.validate().is_err(),
            "upstream API credentials require transport security"
        );
    }

    #[test]
    fn loopback_mock_is_allowed_without_real_credentials() {
        let mut c = RuntimeConfig {
            upstream_base_url: Some("http://127.0.0.1:32199/v1".into()),
            ..RuntimeConfig::default()
        };
        c.api_keys.push("sk-local-test-0000000000000000".into());
        assert!(c.validate().is_ok());
    }
}

#[cfg(test)]
mod transport_configuration_tests {
    use super::*;
    fn mock_config() -> RuntimeConfig {
        RuntimeConfig {
            relay_mode: RelayMode::LocalMock,
            upstream_base_url: Some("http://127.0.0.1:12345/v1".into()),
            api_keys: vec!["sk-local-test-0000000000000000".into()],
            ..RuntimeConfig::default()
        }
    }
    #[test]
    fn mock_mode_is_explicit_and_accepts_local_fixtures() {
        assert_eq!(RuntimeConfig::default().relay_mode, RelayMode::Disabled);
        assert!(mock_config().validate().is_ok());
    }
    #[test]
    fn mock_mode_cannot_forward_to_paid_remote_provider_or_bind_publicly() {
        let mut c = mock_config();
        c.upstream_base_url = Some("https://api.openai.com/v1".into());
        assert!(
            c.validate().is_err(),
            "unmetered transport must not contact paid providers"
        );
        c.upstream_base_url = Some("http://127.0.0.1:12345/v1".into());
        c.listen = "0.0.0.0:8080".parse().unwrap();
        assert!(
            c.validate().is_err(),
            "mock transport must not be a public unmetered service"
        );
    }
    #[test]
    fn response_reservation_must_fit_shared_response_budget() {
        let mut c = mock_config();
        c.limits.response_budget_bytes = c.limits.max_response_bytes - 1;
        assert!(c.validate().is_err());
    }
    #[test]
    fn body_timeout_and_extreme_timeouts_cannot_disable_or_overflow_deadline() {
        let mut c = mock_config();
        c.limits.request_body_timeout_seconds = 0;
        assert!(c.validate().is_err());
        c.limits.request_body_timeout_seconds = 30;
        c.limits.total_timeout_seconds = u64::MAX;
        assert!(c.validate().is_err());
    }
}

/// Explicit local experiment only. Secrets have no Debug/Serialize implementation.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelConfig {
    /// Browser authorization preparation in synthetic tests only.
    #[serde(skip)]
    pub local_external_fixture: bool,
    /// In-process provider double and independent, ephemeral test signing key.
    #[serde(skip)]
    pub local_wechat_payment: Option<LocalWechatPayment>,
    /// Canonical public MCP resource origin. Never derived from request headers.
    #[serde(default)]
    pub mcp_public_url: Option<String>,
    /// Test-owned ephemeral SMTP listener, never configured through JSON.
    #[serde(skip)]
    pub local_mail_capture: Option<SocketAddr>,
    /// Ceremonies additionally require an explicit relying party and exact trusted origins.
    #[serde(default)]
    pub webauthn_enabled: bool,
    #[serde(default)]
    pub webauthn_rp_id: String,
    #[serde(default)]
    pub webauthn_origins: Vec<String>,
    pub database_url: String,
    pub jwt_secret: String,
    #[serde(default = "standard_run_mode")]
    pub run_mode: String,
    #[serde(default)]
    pub totp_encryption_key: Option<String>,
}
/// Only available when constructing the application directly in a test.
#[derive(Clone)]
pub struct LocalWechatPayment {
    pub exchange: fn(&str) -> Option<(String, String)>,
    pub signing_key: zeroize::Zeroizing<[u8; 32]>,
    pub now: fn() -> u64,
}

fn standard_run_mode() -> String {
    "standard".into()
}
impl PanelConfig {
    pub(crate) fn totp_key(&self) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, ConfigError> {
        let Some(hex) = self.totp_encryption_key.as_deref() else {
            return Ok(None);
        };
        let invalid = || ConfigError("TOTP encryption key must be 64 hexadecimal characters");
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let mut key = zeroize::Zeroizing::new([0; 32]);
        for (index, byte) in key.iter_mut().enumerate() {
            *byte =
                u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
        }
        Ok(Some(key))
    }

    pub(crate) fn open_store(&self) -> Result<sub2api_store::LocalStore, ConfigError> {
        self.totp_key()?;
        if self.database_url.is_empty()
            || self.database_url.len() > 16384
            || self.jwt_secret.len() < 32
            || self.jwt_secret.len() > 4096
        {
            return Err(ConfigError("invalid panel database or JWT secret bounds"));
        }
        if self.run_mode != "standard" && self.run_mode != "simple" {
            return Err(ConfigError("invalid panel run mode"));
        }
        if self
            .jwt_secret
            .chars()
            .any(|c| c.is_control() || c == '\u{7f}')
        {
            return Err(ConfigError("invalid panel JWT secret text"));
        }
        let pg = self
            .database_url
            .parse::<tokio_postgres::Config>()
            .map_err(|_| ConfigError("invalid panel database configuration"))?;
        // Store's loopback-only numeric host policy is enforced on construction;
        // a malformed or remote DSN must fail here before any listener serves it.
        sub2api_store::LocalStore::new_local(pg, sub2api_store::StoreLimits::default())
            .map_err(|_| ConfigError("invalid local panel database policy"))
    }
}
