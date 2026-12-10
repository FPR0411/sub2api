#![forbid(unsafe_code)]
//! Source-compatible, local-only PostgreSQL migration primitives.
mod runner;
use sha2::{Digest, Sha256};
use std::{net::IpAddr, time::Duration};
use tokio_postgres::{Config, config::Host};

#[derive(Clone, Debug)]
pub struct Migration {
    pub name: String,
    pub sql: String,
}
impl Migration {
    pub fn new(name: &str, sql: &str) -> Self {
        Self {
            name: name.into(),
            sql: sql.into(),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub connect: Duration,
    pub lock: Duration,
    pub total: Duration,
    pub statement: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            lock: Duration::from_secs(30),
            total: Duration::from_secs(180),
            statement: Duration::from_secs(60),
        }
    }
}
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("migration already running for this shared instance")]
    Busy,
    #[error("numeric loopback database required")]
    LocalOnly,
    #[error("invalid migration resource limits or catalog")]
    InvalidInput,
    #[error("invalid migration execution mode")]
    InvalidMode,
    #[error("migration checksum mismatch: {0}")]
    Checksum(String),
    #[error("migration database failure: SQLSTATE {0}")]
    Database(String),
    #[error("migration deadline elapsed; inspect original filename before retrying")]
    Timeout,
    #[error("duplicate payment order references block unique index migration")]
    DuplicatePayments,
}
#[derive(Default, Debug, Eq, PartialEq)]
pub struct Report {
    pub applied: usize,
    pub skipped: usize,
    pub empty: usize,
}
#[derive(Clone)]
pub struct LocalMigrator {
    pg: Config,
    limits: Limits,
    admission: std::sync::Arc<tokio::sync::Semaphore>,
}
impl LocalMigrator {
    pub fn new(pg: Config, limits: Limits) -> Result<Self, Error> {
        let [Host::Tcp(host)] = pg.get_hosts() else {
            return Err(Error::LocalOnly);
        };
        if host.parse::<IpAddr>().map_or(true, |ip| !ip.is_loopback())
            || pg.get_ports().len() != 1
            || pg.get_ports()[0] == 0
            || pg.get_hostaddrs().len() > 1
            || pg.get_hostaddrs().iter().any(|ip| !ip.is_loopback())
        {
            return Err(Error::LocalOnly);
        };
        if [limits.connect, limits.lock, limits.total, limits.statement]
            .iter()
            .any(|d| *d < Duration::from_millis(1) || *d > Duration::from_secs(600))
        {
            return Err(Error::InvalidInput);
        };
        Ok(Self {
            pg,
            limits,
            admission: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    pub async fn apply(&self, catalog: &[Migration]) -> Result<Report, Error> {
        let slot = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        runner::apply(self.pg.clone(), self.limits, catalog, slot).await
    }
}
include!(concat!(env!("OUT_DIR"), "/catalog.rs"));
pub fn embedded_catalog() -> Vec<Migration> {
    EMBEDDED
        .iter()
        .map(|(name, sql)| Migration::new(name, sql))
        .collect()
}
fn go_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\x0b'
            | '\x0c'
            | '\r'
            | ' '
            | '\u{0085}'
            | '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}
fn go_trim(s: &str) -> &str {
    s.trim_matches(go_space)
}
pub fn checksum(sql: &str) -> String {
    let mut h = Sha256::new();
    h.update(go_trim(sql).as_bytes());
    format!("{:x}", h.finalize())
}
const RULES: &[(&str, &[&str])] = &[
    (
        "054_drop_legacy_cache_columns.sql",
        &[
            "82de761156e03876653e7a6a4eee883cd927847036f779b0b9f34c42a8af7a7d",
            "182c193f3359946cf094090cd9e57d5c3fd9abaffbc1e8fc378646b8a6fa12b4",
        ],
    ),
    (
        "061_add_usage_log_request_type.sql",
        &[
            "66207e7aa5dd0429c2e2c0fabdaf79783ff157fa0af2e81adff2ee03790ec65c",
            "08a248652cbab7cfde147fc6ef8cda464f2477674e20b718312faa252e0481c0",
            "222b4a09c797c22e5922b6b172327c824f5463aaa8760e4f621bc5c22e2be0f3",
        ],
    ),
    (
        "109_auth_identity_compat_backfill.sql",
        &[
            "0580b4602d85435edf9aca1633db580bb3932f26517f75134106f80275ec2ace",
            "551e498aa5616d2d91096e9d72cf9fb36e418ee22eacc557f8811cadbc9e20ee",
        ],
    ),
    (
        "110_pending_auth_and_provider_default_grants.sql",
        &[
            "32cf87ee787b1bb36b5c691367c96eee37518fa3eed6f3322cf68795e3745279",
            "e3d1f433be2b564cfbdc549adf98fce13c5c7b363ebc20fd05b765d0563b0925",
        ],
    ),
    (
        "112_add_payment_order_provider_key_snapshot.sql",
        &[
            "b75f8f56d39455682787696a3d92ad25b055444ca328fb7fca9a460a15d68d99",
            "ffd3e8a2c9295fa9cbefefd629a78268877e5b51bc970a82d9b3f46ec4ebd15e",
        ],
    ),
    (
        "115_auth_identity_legacy_external_backfill.sql",
        &[
            "022aadd97bb53e755f0cf7a3a957e0cb1a1353b0c39ec4de3234acd2871fd04f",
            "4cf39e508be9fd1a5aa41610cbbebeb80385c9adda45bf78a706de9db4f1385f",
        ],
    ),
    (
        "116_auth_identity_legacy_external_safety_reports.sql",
        &[
            "07edb09fa8d04ffb172b0621e3c22f4d1757d20a24ae267b3b36b087ab72d488",
            "f7757bd929ac67ffb08ce69fa4cf20fad39dbff9d5a5085fb2adabb7607e5877",
        ],
    ),
    (
        "118_wechat_dual_mode_and_auth_source_defaults.sql",
        &[
            "b54194d7a3e4fbf710e0a3590d22a2fe7966804c487052a356e0b55f53ef96b0",
            "e0cdf835d6c688d64100f483d31bc02ac9ebad414bf1837af239a84bf75b8227",
            "a38243ca0a72c3a01c0a92b7986423054d6133c0399441f853b99802852720fb",
        ],
    ),
    (
        "119_enforce_payment_orders_out_trade_no_unique.sql",
        &[
            "0bbe809ae48a9d811dabda1ba1c74955bd71c4a9cc610f9128816818dfa6c11e",
            "ebd2c67cce0116393fb4f1b5d5116a67c6aceb73820dfb5133d1ff6f36d72d34",
        ],
    ),
    (
        "120_enforce_payment_orders_out_trade_no_unique_notx.sql",
        &[
            "34aadc0db59a4e390f92a12b73bd74642d9724f33124f73638ae00089ea5e074",
            "e77921f79d539bc24575cb9c16cbe566d2b23ce816190343d0a7568f6a3fcf61",
            "707431450603e70a43ce9fbd61e0c12fa67da4875158ccefabacea069587ab22",
            "04b082b5a239c525154fe9185d324ee2b05ff90da9297e10dba19f9be79aa59a",
        ],
    ),
    (
        "123_fix_legacy_auth_source_grant_on_signup_defaults.sql",
        &[
            "2ce43c2cd89e9f9e1febd34a407ed9e84d177386c5544b6f02c1f58a21129f57",
            "6cd33422f215dcd1f486ab6f35c0ea5805d9ca69bb25906d94bc649156657145",
        ],
    ),
    (
        "159_batch_image_foundation.sql",
        &[
            "d902b70982025ec519749faf058aab7631e82c3f48167b9a4ae4db718eb72cce",
            "82da85b5d98e67a0507647b873a40373e84538e4adafdeed6767c0ac8b6570b2",
        ],
    ),
    (
        "161_batch_image_pricing_snapshot.sql",
        &[
            "4012af3e43636cb6af22e0176d59d1fcc70615c0f310194329461ae462c4fbd6",
            "96d915c9b7a6941ae99039e0ff3f1a61481eb9bddd933d11c6fadb2274554e87",
        ],
    ),
    (
        "195_channel_monitor_mode.sql",
        &[
            "13f3792f3e3e53ee96e26415c884cf8062c77172824b54fcc9a8c0c2b1f185ec",
            "4c74fe33ef2274cc72e1bb49671e651274532c034b29f5b2982c2a4c88d101a6",
        ],
    ),
    (
        "220_clear_non_grok_video_generation_config.sql",
        &[
            "85e320b9ec64f2d3fcd8cf705b2b4e76a7b49f7a57140c14bff97f32691c818b",
            "3da48c8fdffe6390325f43d08b8e353e0a365df43d44a78dbbe655d0deb18402",
        ],
    ),
    (
        "219_group_search_price_per_1k.sql",
        &[
            "e86786ebcc3b14206fd2d321380a4e50e80cdadbfcf4962c639255e6a14008db",
            "df6ffd71b97e30ec2c8fe7b95e15783042dea58c553e32701ee7c42a5619af80",
        ],
    ),
    (
        "218_group_audio_voice_pricing.sql",
        &[
            "40ee9f3a2af0e0a5e99dabc878fd0fe98be1011f26bcfcefcac7197f7081f0e7",
            "c2a5e5b4ffd6968ad1c10593289fbc11192cdea19fec3ed9bce3a84eff9a8351",
        ],
    ),
];
pub fn compatible(name: &str, db: &str, file: &str) -> bool {
    RULES
        .iter()
        .find(|(n, _)| *n == name)
        .is_some_and(|(_, v)| v.contains(&db) && v.contains(&file))
}
pub fn validate_mode(name: &str, content: &str) -> Result<bool, Error> {
    let n = go_trim(name).to_lowercase();
    let non = n.ends_with("_notx.sql");
    let upper = content.to_uppercase();
    if !non {
        if upper.contains("CONCURRENTLY") {
            return Err(Error::InvalidMode);
        };
        return Ok(false);
    }
    if ["BEGIN", "COMMIT", "ROLLBACK"]
        .iter()
        .any(|x| upper.contains(x))
    {
        return Err(Error::InvalidMode);
    };
    for stmt in content.split(';') {
        let t = strip_comment(stmt.trim());
        if t.is_empty() {
            continue;
        };
        let u = t.to_uppercase();
        if !u.contains("CONCURRENTLY") {
            return Err(Error::InvalidMode);
        };
        let create = u.contains("CREATE") && u.contains("INDEX");
        let drop = u.contains("DROP") && u.contains("INDEX");
        if !create && !drop {
            return Err(Error::InvalidMode);
        };
        if create && !u.contains("IF NOT EXISTS") {
            return Err(Error::InvalidMode);
        };
        if drop && !u.contains("IF EXISTS") {
            return Err(Error::InvalidMode);
        }
    }
    Ok(true)
}
fn strip_comment(s: &str) -> String {
    // No per-line pointer vector: newline-dense bounded input must not amplify
    // into millions of temporary slice descriptors. Go splits on LF, not CR.
    let mut out = String::with_capacity(s.len());
    for (i, line) in s.split('\n').enumerate() {
        if i != 0 {
            out.push('\n')
        };
        out.push_str(line.split_once("--").map_or(line, |(a, _)| a));
    }
    go_trim(&out).to_owned()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checksum_uses_go_trim_but_preserves_comments_and_bom() {
        assert_eq!(
            checksum(" \t\n\u{0085}SELECT 1;\u{3000}"),
            "17db4fd369edb9244b9f91d9aeed145c3d04ad8ba6e95d06247f07a63527d11a"
        );
        assert_ne!(checksum("SELECT 1;"), checksum("-- note\nSELECT 1;"));
        assert_ne!(checksum("SELECT 1;"), checksum("\u{feff}SELECT 1;"));
    }
    #[test]
    fn embedded_catalog_contains_all_306_unchanged_root_sql_files() {
        let files = embedded_catalog();
        assert_eq!(files.len(), 306);
        assert_eq!(
            files.last().unwrap().name,
            "252_channel_pricing_ultrafast_multiplier.sql"
        );
    }
    #[test]
    fn all_17_whitelist_sets_equal_original_source() {
        let source = include_str!("../../../backend/internal/repository/migrations_runner.go");
        let mut found = 0;
        for line in source.lines().filter(|l| {
            l.contains(".sql\":") && l.contains("newMigrationChecksumCompatibilityRule(")
        }) {
            let fields: Vec<_> = line.split('"').collect();
            let name = fields[1];
            let hashes: Vec<_> = fields
                .iter()
                .skip(3)
                .step_by(2)
                .filter(|s| s.len() == 64)
                .copied()
                .collect();
            let ours = RULES
                .iter()
                .find(|(n, _)| *n == name)
                .expect("missing original whitelist rule")
                .1;
            assert_eq!(ours, hashes.as_slice(), "{name}");
            found += 1;
        }
        assert_eq!(found, 17);
        assert_eq!(RULES.len(), 17);
    }
    #[test]
    fn unicode_uppercase_in_comments_and_names_matches_go_mode_rejection() {
        assert!(
            validate_mode(
                "001_notx.sql",
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS begın_idx ON t(id)"
            )
            .is_err()
        );
    }
    #[test]
    fn whitespace_only_checksum_is_sha256_of_empty() {
        assert_eq!(
            checksum(" \n\u{0085}\u{3000}"),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
    #[test]
    fn notx_mode_keeps_original_substring_and_semicolon_rules() {
        assert!(validate_mode("001.sql", "-- CONCURRENTLY\nSELECT 1;").is_err());
        assert!(
            validate_mode(
                "001_notx.sql",
                "-- BEGIN a build\nCREATE INDEX CONCURRENTLY IF NOT EXISTS a ON t(id);"
            )
            .is_err()
        );
        assert!(validate_mode("001_notx.sql", "CREATE INDEX CONCURRENTLY a ON t(id);").is_err());
        assert!(
            validate_mode(
                "001_notx.sql",
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS a ON t(id); SELECT 1;"
            )
            .is_err()
        );
        assert!(validate_mode(" 001_NOTX.SQL ","-- note\nCREATE INDEX CONCURRENTLY IF NOT EXISTS a ON t(id);DROP INDEX CONCURRENTLY IF EXISTS b;-- tail").unwrap());
        assert!(!validate_mode("001.sql", "CREATE TABLE t(id int);").unwrap());
    }
    #[test]
    fn historical_checksum_rule_is_filename_and_both_known_values_only() {
        let a = "82de761156e03876653e7a6a4eee883cd927847036f779b0b9f34c42a8af7a7d";
        let b = "182c193f3359946cf094090cd9e57d5c3fd9abaffbc1e8fc378646b8a6fa12b4";
        for (db, file) in [(a, b), (b, a), (a, a), (b, b)] {
            assert!(compatible("054_drop_legacy_cache_columns.sql", db, file));
        }
        assert!(!compatible("unknown.sql", a, b));
        assert!(!compatible(
            "054_drop_legacy_cache_columns.sql",
            a,
            &"0".repeat(64)
        ));
        assert!(!compatible(
            "054_drop_legacy_cache_columns.sql",
            &"0".repeat(64),
            a
        ));
    }
    #[test]
    fn local_connection_policy_rejects_dns_remote_and_hostaddr_overrides() {
        for h in ["localhost", "192.0.2.1"] {
            let mut c = Config::new();
            c.host(h).port(55432);
            assert!(matches!(
                LocalMigrator::new(c, Limits::default()),
                Err(Error::LocalOnly)
            ));
        }
        let mut c = Config::new();
        c.host("127.0.0.1")
            .hostaddr("192.0.2.1".parse().unwrap())
            .port(55432);
        assert!(matches!(
            LocalMigrator::new(c, Limits::default()),
            Err(Error::LocalOnly)
        ));
    }
}
