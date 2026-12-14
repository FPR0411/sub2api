#![forbid(unsafe_code)]
//! Local-only PostgreSQL boundary. Not connected to public HTTP or paid relay.
mod account_quota;
pub mod available_groups;
pub mod group_rates;
pub mod identity;
pub mod key_create;
pub mod key_delete;
pub mod key_detail;
mod key_group;
pub mod key_list;
pub mod key_update;
pub mod registration;
pub mod settings;
pub mod usage_list;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use std::{net::IpAddr, sync::Arc, time::Duration};
use sub2api_billing::{BillingCommand, BillingError};
use tokio::sync::Semaphore;
use tokio_postgres::{Config, NoTls, config::Host};

#[derive(Clone, Copy, Debug)]
pub struct StoreLimits {
    pub connections: usize,
    pub admitted: usize,
    pub acquire_timeout: Duration,
    pub operation_timeout: Duration,
    pub statement_timeout: Duration,
}
impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            connections: 4,
            admitted: 8,
            acquire_timeout: Duration::from_secs(1),
            operation_timeout: Duration::from_secs(6),
            statement_timeout: Duration::from_secs(5),
        }
    }
}
pub const DEFAULT_SERVER_TIMEZONE: &str = "Asia/Shanghai";

/// Bounds checked before use as a parameter. PostgreSQL resolves the IANA name.
pub fn validate_timezone_text(name: &str) -> Result<(), StoreError> {
    if name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_+-".contains(&byte))
    {
        return Err(StoreError::InvalidTimezone);
    }
    Ok(())
}

#[derive(Clone)]
pub struct LocalStore {
    pool: Pool,
    admission: Arc<Semaphore>,
    custom_failures: Arc<key_create::CustomFailures>,
    limits: StoreLimits,
    server_timezone: Arc<str>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BillingResult {
    pub applied: bool,
    pub new_balance: Option<String>,
    pub balance_overdrafted: bool,
    pub api_key_quota_exhausted: bool,
    pub quota_state: Option<AccountQuotaState>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountQuotaState {
    pub total_used: String,
    pub total_limit: String,
    pub daily_used: String,
    pub daily_limit: String,
    pub weekly_used: String,
    pub weekly_limit: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreSnapshot {
    pub connections: usize,
    pub available: usize,
    pub admitted: usize,
}
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database access requires one numeric loopback host and port")]
    LocalOnly,
    #[error("invalid database resource limits")]
    InvalidLimits,
    #[error("invalid server timezone")]
    InvalidTimezone,
    #[error("database admission exhausted")]
    Busy,
    #[error("database connection acquisition timed out")]
    AcquireTimeout,
    #[error("database connection unavailable")]
    Unavailable,
    #[error("billing input invalid: {0}")]
    Billing(#[from] BillingError),
    #[error("billing request fingerprint conflict")]
    Conflict,
    #[error("billing user not found")]
    UserNotFound,
    #[error("billing subscription not found")]
    SubscriptionNotFound,
    #[error("database statement failed (SQLSTATE {0}); retry only with the same request identity")]
    Database(String),
    #[error(
        "billing operation timed out; outcome unknown, retry only with the same request identity"
    )]
    OutcomeUnknown,
    #[error("commit result unknown; retry only with the same request identity")]
    CommitOutcomeUnknown,
}
impl LocalStore {
    /// This first persistence boundary intentionally permits no remote database.
    pub fn new_local(mut pg: Config, limits: StoreLimits) -> Result<Self, StoreError> {
        let [Host::Tcp(host)] = pg.get_hosts() else {
            return Err(StoreError::LocalOnly);
        };
        if !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            || pg.get_ports().len() != 1
            || pg.get_ports()[0] == 0
            || pg.get_hostaddrs().len() > 1
            || pg.get_hostaddrs().iter().any(|ip| !ip.is_loopback())
        {
            return Err(StoreError::LocalOnly);
        }
        if !(1..=32).contains(&limits.connections)
            || !(1..=128).contains(&limits.admitted)
            || [
                limits.acquire_timeout,
                limits.operation_timeout,
                limits.statement_timeout,
            ]
            .iter()
            .any(|d| *d < Duration::from_millis(1) || *d > Duration::from_secs(60))
        {
            return Err(StoreError::InvalidLimits);
        }
        pg.connect_timeout(limits.acquire_timeout);
        let manager = Manager::from_config(
            pg,
            NoTls,
            ManagerConfig {
                recycling_method: RecyclingMethod::Verified,
            },
        );
        let pool = Pool::builder(manager)
            .runtime(Runtime::Tokio1)
            .max_size(limits.connections)
            .build()
            .map_err(|_| StoreError::InvalidLimits)?;
        Ok(Self {
            pool,
            admission: Arc::new(Semaphore::new(limits.admitted)),
            custom_failures: Arc::default(),
            limits,
            server_timezone: Arc::from(DEFAULT_SERVER_TIMEZONE),
        })
    }
    pub fn with_server_timezone(mut self, name: &str) -> Result<Self, StoreError> {
        validate_timezone_text(name)?;
        if !name.is_empty() {
            self.server_timezone = Arc::from(name);
        }
        Ok(self)
    }
    pub fn server_timezone(&self) -> &str {
        &self.server_timezone
    }
    pub fn snapshot(&self) -> StoreSnapshot {
        let s = self.pool.status();
        StoreSnapshot {
            connections: s.size,
            available: s.available,
            admitted: self.limits.admitted - self.admission.available_permits(),
        }
    }
    /// Caller must retry ambiguous results with the EXACT SAME request identity.
    /// There is no automatic retry, and this API is not wired into paid relay.
    pub async fn apply(&self, command: &BillingCommand) -> Result<BillingResult, StoreError> {
        let _admitted = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let n = command.normalize()?;
        let quota_account = matches!(
            command.account_type.to_ascii_lowercase().as_str(),
            "apikey" | "bedrock" | "service_account"
        );
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        // A cancelled/failed transaction must never return a possibly busy client
        // to the pool. Removing the Object drops ClientWrapper and aborts its IO
        // task, closing the socket and releasing the server-side transaction.
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            apply_transaction(
                lease.object.as_mut().expect("owned until drop"),
                &n,
                self.limits.statement_timeout,
                (
                    quota_account,
                    command.account_quota_has_daily_limit,
                    command.account_quota_has_weekly_limit,
                ),
            ),
        )
        .await;
        match result {
            Ok(Ok(result)) => {
                lease.clean = true;
                Ok(result)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(StoreError::OutcomeUnknown),
        }
    }
}
struct QuarantinedClient {
    object: Option<deadpool_postgres::Object>,
    clean: bool,
}
impl Drop for QuarantinedClient {
    fn drop(&mut self) {
        if !self.clean
            && let Some(object) = self.object.take()
        {
            drop(deadpool_postgres::Object::take(object));
        }
    }
}
fn database_error(error: tokio_postgres::Error) -> StoreError {
    // Do not leak SQL text, row contents, credentials or server error DETAIL.
    StoreError::Database(error.code().map_or("unknown", |c| c.code()).to_owned())
}
async fn apply_transaction(
    client: &mut deadpool_postgres::Object,
    n: &sub2api_billing::NormalizedBilling,
    statement_timeout: Duration,
    account_policy: (bool, bool, bool),
) -> Result<BillingResult, StoreError> {
    let tx = client.transaction().await.map_err(database_error)?;
    tx.batch_execute(&format!(
        "SET LOCAL search_path = pg_catalog, public; SET LOCAL statement_timeout = {};",
        statement_timeout.as_millis()
    ))
    .await
    .map_err(database_error)?;
    let claimed=tx.query_opt("INSERT INTO usage_billing_dedup(request_id,api_key_id,request_fingerprint) VALUES($1,$2,$3) ON CONFLICT(request_id,api_key_id) DO NOTHING RETURNING id",&[&n.request_id,&n.api_key_id,&n.fingerprint]).await.map_err(database_error)?;
    let existing = if claimed.is_none() {
        tx.query_opt("SELECT request_fingerprint FROM usage_billing_dedup WHERE request_id=$1 AND api_key_id=$2",&[&n.request_id,&n.api_key_id]).await.map_err(database_error)?
            .ok_or_else(||StoreError::Database("dedup_missing".to_owned()))?.try_get::<_,String>(0).map(Some).map_err(database_error)?
    } else {
        tx.query_opt("SELECT request_fingerprint FROM usage_billing_dedup_archive WHERE request_id=$1 AND api_key_id=$2",&[&n.request_id,&n.api_key_id]).await.map_err(database_error)?
            .map(|row|row.try_get::<_,String>(0)).transpose().map_err(database_error)?
    };
    if let Some(existing) = existing {
        let same = existing.trim() == n.fingerprint.trim();
        // Essential for archive hits: do not leave the new hot claim behind.
        tx.rollback().await.map_err(database_error)?;
        return if same {
            Ok(BillingResult::default())
        } else {
            Err(StoreError::Conflict)
        };
    }
    let mut result = BillingResult {
        applied: true,
        ..Default::default()
    };
    if n.subscription_cost != "0.00000000"
        && let Some(subscription) = n.subscription_id
    {
        let changed=tx.execute("UPDATE user_subscriptions us SET daily_usage_usd=us.daily_usage_usd+$1::text::numeric,weekly_usage_usd=us.weekly_usage_usd+$1::text::numeric,monthly_usage_usd=us.monthly_usage_usd+$1::text::numeric,updated_at=NOW() FROM groups g WHERE us.id=$2 AND us.deleted_at IS NULL AND us.group_id=g.id AND g.deleted_at IS NULL",&[&n.subscription_cost,&subscription]).await.map_err(database_error)?;
        if changed == 0 {
            return Err(StoreError::SubscriptionNotFound);
        }
    }
    if n.balance_cost != "0.00000000" {
        let first=tx.query_opt("UPDATE users SET balance=balance-$1::text::numeric,updated_at=NOW() WHERE id=$2 AND deleted_at IS NULL AND balance>=$1::text::numeric RETURNING balance::text",&[&n.balance_cost,&n.user_id]).await.map_err(database_error)?;
        let row = if let Some(row) = first {
            row
        } else {
            result.balance_overdrafted = true;
            tx.query_opt("UPDATE users SET balance=balance-$1::text::numeric,updated_at=NOW() WHERE id=$2 AND deleted_at IS NULL RETURNING balance::text",&[&n.balance_cost,&n.user_id]).await.map_err(database_error)?.ok_or(StoreError::UserNotFound)?
        };
        result.new_balance = Some(row.try_get(0).map_err(database_error)?);
    }
    if n.api_key_quota_cost != "0.00000000" {
        let row=tx.query_opt("UPDATE api_keys SET quota_used=quota_used+$1::text::numeric,status=CASE WHEN quota>0 AND status='active' AND quota_used<quota AND quota_used+$1::text::numeric>=quota THEN 'quota_exhausted' ELSE status END,updated_at=NOW() WHERE id=$2 AND deleted_at IS NULL RETURNING quota>0 AND quota_used>=quota AND quota_used-$1::text::numeric<quota",&[&n.api_key_quota_cost,&n.api_key_id]).await.map_err(database_error)?;
        if let Some(row) = row {
            result.api_key_quota_exhausted = row.try_get(0).map_err(database_error)?;
        }
    }
    if n.api_key_rate_limit_cost != "0.00000000" {
        tx.execute("UPDATE api_keys SET usage_5h=CASE WHEN window_5h_start IS NOT NULL AND window_5h_start+INTERVAL '5 hours'<=NOW() THEN $1::text::numeric ELSE usage_5h+$1::text::numeric END,usage_1d=CASE WHEN window_1d_start IS NOT NULL AND window_1d_start+INTERVAL '24 hours'<=NOW() THEN $1::text::numeric ELSE usage_1d+$1::text::numeric END,usage_7d=CASE WHEN window_7d_start IS NOT NULL AND window_7d_start+INTERVAL '7 days'<=NOW() THEN $1::text::numeric ELSE usage_7d+$1::text::numeric END,window_5h_start=CASE WHEN window_5h_start IS NULL OR window_5h_start+INTERVAL '5 hours'<=NOW() THEN NOW() ELSE window_5h_start END,window_1d_start=CASE WHEN window_1d_start IS NULL OR window_1d_start+INTERVAL '24 hours'<=NOW() THEN date_trunc('day',NOW()) ELSE window_1d_start END,window_7d_start=CASE WHEN window_7d_start IS NULL OR window_7d_start+INTERVAL '7 days'<=NOW() THEN date_trunc('day',NOW()) ELSE window_7d_start END,updated_at=NOW() WHERE id=$2 AND deleted_at IS NULL",&[&n.api_key_rate_limit_cost,&n.api_key_id]).await.map_err(database_error)?;
    }
    if n.account_quota_cost != "0.00000000" && account_policy.0 {
        result.quota_state = account_quota::increment(
            &tx,
            n.account_id,
            &n.account_quota_cost,
            account_policy.1,
            account_policy.2,
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|_| StoreError::CommitOutcomeUnknown)?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn config(host: &str) -> Config {
        let mut c = Config::new();
        c.host(host)
            .port(55432)
            .user("postgres")
            .dbname("sub2api_rust_store_test");
        c
    }
    #[test]
    fn remote_names_unix_defaults_and_multiple_hosts_are_rejected_before_connect() {
        for c in [config("localhost"), config("192.0.2.1"), Config::new(), {
            let mut c = config("127.0.0.1");
            c.host("::1");
            c
        }] {
            assert!(matches!(
                LocalStore::new_local(c, StoreLimits::default()),
                Err(StoreError::LocalOnly)
            ));
        }
        for h in ["127.0.0.1", "::1"] {
            assert!(LocalStore::new_local(config(h), StoreLimits::default()).is_ok());
        }
    }
    #[test]
    fn hostaddr_override_cannot_bypass_loopback_or_add_targets() {
        let mut remote = config("127.0.0.1");
        remote.hostaddr("192.0.2.1".parse().unwrap());
        let mut multiple = config("127.0.0.1");
        multiple
            .hostaddr("127.0.0.1".parse().unwrap())
            .hostaddr("::1".parse().unwrap());
        for c in [remote, multiple] {
            assert!(matches!(
                LocalStore::new_local(c, StoreLimits::default()),
                Err(StoreError::LocalOnly)
            ));
        }
        let mut local = config("127.0.0.1");
        local.hostaddr("127.0.0.1".parse().unwrap());
        assert!(LocalStore::new_local(local, StoreLimits::default()).is_ok());
    }
    #[test]
    fn zero_excessive_and_unbounded_limits_reject() {
        let d = StoreLimits::default();
        for l in [
            StoreLimits {
                connections: 0,
                ..d
            },
            StoreLimits {
                connections: 33,
                ..d
            },
            StoreLimits { admitted: 0, ..d },
            StoreLimits { admitted: 129, ..d },
            StoreLimits {
                acquire_timeout: Duration::ZERO,
                ..d
            },
            StoreLimits {
                operation_timeout: Duration::from_secs(61),
                ..d
            },
            StoreLimits {
                statement_timeout: Duration::ZERO,
                ..d
            },
        ] {
            assert!(matches!(
                LocalStore::new_local(config("127.0.0.1"), l),
                Err(StoreError::InvalidLimits)
            ));
        }
    }
}

pub mod api_key;
pub mod profile;

pub mod self_announcements;

pub mod self_monitors;

pub mod self_notice;

pub mod ceremony;
pub mod self_passkeys;

pub mod self_subscriptions;

pub mod self_affiliate;

pub mod self_redeem;

pub mod self_recovery;

pub mod self_channels;

pub mod self_mcp;
