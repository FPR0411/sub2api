//! Bounded password compatibility foundation; not an HTTP authentication service.
use base64::Engine as _;
use std::{fmt, sync::Arc};
use tokio::sync::Semaphore;

pub const GO_DEFAULT_COST: u32 = 10;
pub const MAX_GENERATION_BYTES: usize = 72;
pub const MAX_STORED_HASH_BYTES: usize = 1024;
pub const MAX_CONFIGURED_COST: u32 = 16;
pub const MAX_CONFIGURED_VERIFY_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasswordLimits {
    pub workers: usize,
    pub max_cost: u32,
    pub max_verify_bytes: usize,
}
impl Default for PasswordLimits {
    fn default() -> Self {
        Self {
            workers: 2,
            max_cost: 12,
            max_verify_bytes: 4096,
        }
    }
}

/// An explicit persistence value, not a public DTO or logging value.
#[derive(Clone, Eq, PartialEq)]
pub struct PasswordHash(String);
impl PasswordHash {
    pub fn expose_hash(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordHash([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PasswordError {
    #[error("invalid password worker limits")]
    InvalidLimits,
    #[error("password generation exceeds 72 bytes")]
    PasswordTooLong,
    #[error("password verification input exceeds resource limit")]
    InputTooLong,
    #[error("malformed or unsupported password hash")]
    MalformedHash,
    #[error("password hash cost exceeds configured resource limit")]
    CostLimit,
    #[error("password workers exhausted")]
    Busy,
    #[error("password worker unavailable")]
    WorkerUnavailable,
    #[error("password hashing failed")]
    HashingFailed,
}

/// Clone this facade so every caller shares the same admission bound.
#[derive(Clone)]
pub struct PasswordWorker {
    limits: PasswordLimits,
    admission: Arc<Semaphore>,
}
impl fmt::Debug for PasswordWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordWorker")
            .field("limits", &self.limits)
            .field("active", &self.active_workers())
            .finish()
    }
}
impl PasswordWorker {
    pub fn new(limits: PasswordLimits) -> Result<Self, PasswordError> {
        if !(1..=32).contains(&limits.workers)
            || !(GO_DEFAULT_COST..=MAX_CONFIGURED_COST).contains(&limits.max_cost)
            || !(MAX_GENERATION_BYTES..=MAX_CONFIGURED_VERIFY_BYTES)
                .contains(&limits.max_verify_bytes)
        {
            return Err(PasswordError::InvalidLimits);
        }
        Ok(Self {
            limits,
            admission: Arc::new(Semaphore::new(limits.workers)),
        })
    }
    pub fn active_workers(&self) -> usize {
        self.limits.workers - self.admission.available_permits()
    }
    /// Hash raw bytes without trimming or text normalization. Go rejects only
    /// lengths greater than 72 here; the crate's non_truncating_hash rejects 72.
    pub async fn hash(&self, password: &[u8]) -> Result<PasswordHash, PasswordError> {
        if password.len() > MAX_GENERATION_BYTES {
            return Err(PasswordError::PasswordTooLong);
        }
        self.run_owned(password, None, |password, _| {
            bcrypt::hash_with_result(password, GO_DEFAULT_COST)
                .map(|parts| PasswordHash(parts.format_for_version(bcrypt::Version::TwoA)))
                .map_err(|_| PasswordError::HashingFailed)
        })
        .await?
    }
    /// Verify standard stored bcrypt encodings. Noncanonical Go-parser inputs
    /// deliberately fail closed; cost and byte caps are checked before spawning.
    pub async fn verify(&self, password: &[u8], hash: &str) -> Result<bool, PasswordError> {
        if password.len() > self.limits.max_verify_bytes || hash.len() > MAX_STORED_HASH_BYTES {
            return Err(PasswordError::InputTooLong);
        }
        validate_hash(hash, self.limits.max_cost)?;
        self.run_owned(password, Some(hash), |password, hash| {
            bcrypt::verify(password, &hash.expect("owned validated hash"))
                .map_err(|_| PasswordError::MalformedHash)
        })
        .await?
    }
    // Acquire before copying inputs, so rejected callers do not allocate owned
    // secrets or create an unbounded blocking queue. Inputs are already bounded.
    async fn run_owned<T: Send + 'static>(
        &self,
        password: &[u8],
        hash: Option<&str>,
        job: impl FnOnce(Vec<u8>, Option<String>) -> T + Send + 'static,
    ) -> Result<T, PasswordError> {
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| PasswordError::Busy)?;
        let password = password.to_vec();
        let hash = hash.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            // The blocking closure owns this permit even if its async caller is
            // cancelled. CPU bcrypt is not abortable and MUST remain accounted.
            let _permit = permit;
            job(password, hash)
        })
        .await
        .map_err(|_| PasswordError::WorkerUnavailable)
    }
    #[cfg(test)]
    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PasswordError> {
        self.run_owned(&[], None, move |_, _| job()).await
    }
}

fn validate_hash(hash: &str, max_cost: u32) -> Result<(), PasswordError> {
    let bytes = hash.as_bytes();
    if bytes.len() != 60
        || bytes[0] != b'$'
        || bytes[1] != b'2'
        || !matches!(bytes[2], b'a' | b'b' | b'y' | b'x')
        || bytes[3] != b'$'
        || bytes[6] != b'$'
        || !bytes[4].is_ascii_digit()
        || !bytes[5].is_ascii_digit()
    {
        return Err(PasswordError::MalformedHash);
    }
    let cost = u32::from(bytes[4] - b'0') * 10 + u32::from(bytes[5] - b'0');
    if !(4..=31).contains(&cost) {
        return Err(PasswordError::MalformedHash);
    }
    if cost > max_cost {
        return Err(PasswordError::CostLimit);
    }
    if !bytes[7..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/'))
    {
        return Err(PasswordError::MalformedHash);
    }
    // Reject noncanonical trailing base64 bits before any expensive work.
    let salt = bcrypt::BASE_64
        .decode(&bytes[7..29])
        .map_err(|_| PasswordError::MalformedHash)?;
    let digest = bcrypt::BASE_64
        .decode(&bytes[29..])
        .map_err(|_| PasswordError::MalformedHash)?;
    if salt.len() != 16 || digest.len() != 23 {
        return Err(PasswordError::MalformedHash);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[tokio::test]
    async fn cancelled_waiter_keeps_admission_until_actual_blocking_work_finishes() {
        let worker = PasswordWorker::new(PasswordLimits {
            workers: 1,
            ..PasswordLimits::default()
        })
        .unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let clone = worker.clone();
        let waiter = tokio::spawn(async move {
            clone
                .run(move || {
                    let _ = started_tx.send(());
                    release_rx.recv().expect("test releases blocking work");
                })
                .await
        });
        started_rx.await.unwrap();
        assert_eq!(worker.active_workers(), 1);
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        let during_cancel = worker.run(|| ()).await;
        let active_during_cancel = worker.active_workers();
        // Always unblock before asserting, including in the intentionally RED case.
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while worker.active_workers() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            matches!(during_cancel, Err(PasswordError::Busy)),
            "caller cancellation must not free still-running CPU admission"
        );
        assert_eq!(active_during_cancel, 1);
        assert!(worker.run(|| ()).await.is_ok());
    }
}
