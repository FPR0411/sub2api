//! Bounded process-local auth state. NOT Redis-equivalent: restart loses sessions
//! and counters; separate processes do not share revocation or rate limits.
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};

pub(super) const REFRESH_TTL_SECONDS: u64 = 30 * 24 * 3600;
const MAX_SESSIONS: usize = 4096;
const MAX_USER_SESSIONS: usize = 32;
const MAX_RATE_KEYS: usize = 1024;
#[derive(Clone)]
pub(super) struct Session {
    pub user_id: i64,
    pub token_version: i64,
    pub totp_verified: bool,
    pub family: String,
    pub binding: String,
    pub expires_at: u64,
    rotating: bool,
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session([REDACTED])")
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SessionError {
    Invalid,
    Expired,
    Capacity,
    Unavailable,
}
#[derive(Default)]
struct Inner {
    sessions: HashMap<[u8; 32], Session>,
    rates: HashMap<String, VecDeque<u64>>,
}
#[derive(Default)]
pub(super) struct AuthState {
    inner: Mutex<Inner>,
}
/// A consumed refresh stays in the bounded map while the caller awaits I/O.
/// It cannot be consumed again. Revocation can still find it, and cancellation
/// removes it without keeping a second index or a lock across an await.
pub(super) struct Rotation<'a> {
    state: &'a AuthState,
    hash: [u8; 32],
    pub session: Session,
}
impl Drop for Rotation<'_> {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.state.inner.lock() {
            inner.sessions.remove(&self.hash);
        }
    }
}
impl AuthState {
    /// Sliding window keyed by original middleware namespace + socket peer IP.
    /// Never trust forwarded headers from arbitrary clients in this staged build.
    pub fn allow(&self, kind: &str, peer: &str, limit: usize, now: u64) -> bool {
        if kind.len() > 32 || peer.len() > 64 || limit == 0 || limit > 30 {
            return false;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        inner.rates.retain(|_, hits| {
            while hits.front().is_some_and(|t| now.saturating_sub(*t) >= 60) {
                hits.pop_front();
            }
            !hits.is_empty()
        });
        let key = format!("{kind}:{peer}");
        if !inner.rates.contains_key(&key) && inner.rates.len() >= MAX_RATE_KEYS {
            return false;
        }
        let hits = inner.rates.entry(key).or_default();
        if hits.len() >= limit {
            return false;
        }
        hits.push_back(now);
        true
    }
    pub fn issue(
        &self,
        user_id: i64,
        token_version: i64,
        binding: &str,
        rotation: Option<&Rotation<'_>>,
        now: u64,
        totp_verified: bool,
    ) -> Result<(String, Session), SessionError> {
        if binding.len() > 64 {
            return Err(SessionError::Invalid);
        }
        let token = format!("rt_{}", random_hex::<32>()?);
        let hash = hash_token(&token)?;
        let family = match rotation {
            Some(previous) => previous.session.family.clone(),
            None => random_hex::<16>()?,
        };
        let session = Session {
            rotating: false,
            user_id,
            token_version,
            totp_verified,
            binding: binding.to_owned(),
            family,
            expires_at: now
                .checked_add(REFRESH_TTL_SECONDS)
                .ok_or(SessionError::Unavailable)?,
        };
        let mut inner = self.inner.lock().map_err(|_| SessionError::Unavailable)?;
        inner.sessions.retain(|_, v| v.expires_at > now);
        if inner.sessions.contains_key(&hash) {
            return Err(SessionError::Unavailable);
        }
        if let Some(previous) = rotation {
            // Checking the reservation and inserting its successor must be
            // atomic with respect to revoke_user, revoke_family and logout.
            if !std::ptr::eq(previous.state, self)
                || !inner.sessions.get(&previous.hash).is_some_and(|old| {
                    old.rotating
                        && old.user_id == user_id
                        && old.token_version == token_version
                        && old.family == session.family
                        && old.totp_verified == totp_verified
                })
            {
                return Err(SessionError::Invalid);
            }
            inner.sessions.remove(&previous.hash);
        }
        if inner.sessions.len() >= MAX_SESSIONS
            || inner
                .sessions
                .values()
                .filter(|v| v.user_id == user_id)
                .count()
                >= MAX_USER_SESSIONS
        {
            return Err(SessionError::Capacity);
        }
        inner.sessions.insert(hash, session.clone());
        Ok((token, session))
    }
    /// Single-winner claim. A dropped or rejected request still burns its token.
    pub fn consume(&self, token: &str, now: u64) -> Result<Rotation<'_>, SessionError> {
        let hash = hash_token(token)?;
        let mut inner = self.inner.lock().map_err(|_| SessionError::Unavailable)?;
        let session = inner.sessions.get_mut(&hash).ok_or(SessionError::Invalid)?;
        if session.rotating {
            return Err(SessionError::Invalid);
        }
        if session.expires_at <= now {
            inner.sessions.remove(&hash);
            return Err(SessionError::Expired);
        }
        session.rotating = true;
        Ok(Rotation {
            state: self,
            hash,
            session: session.clone(),
        })
    }
    pub fn revoke(&self, token: &str) -> Result<(), SessionError> {
        let hash = hash_token(token)?;
        self.inner
            .lock()
            .map_err(|_| SessionError::Unavailable)?
            .sessions
            .remove(&hash);
        Ok(())
    }
    pub fn revoke_user(&self, user_id: i64) -> Result<(), SessionError> {
        self.inner
            .lock()
            .map_err(|_| SessionError::Unavailable)?
            .sessions
            .retain(|_, session| session.user_id != user_id);
        Ok(())
    }
    pub fn revoke_family(&self, family: &str) -> Result<(), SessionError> {
        self.inner
            .lock()
            .map_err(|_| SessionError::Unavailable)?
            .sessions
            .retain(|_, s| s.family != family);
        Ok(())
    }
}
pub(super) fn random_hex<const N: usize>() -> Result<String, SessionError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| SessionError::Unavailable)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn hash_token(token: &str) -> Result<[u8; 32], SessionError> {
    // The source format predicate only checks the prefix; bounded arbitrary rt_
    // strings still lookup their SHA256 and simply fail as missing.
    if !token.starts_with("rt_") || token.len() > 8192 {
        return Err(SessionError::Invalid);
    }
    Ok(Sha256::digest(token.as_bytes()).into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits_are_bounded_and_sliding_windows_reopen_at_sixty_seconds() {
        let state = AuthState::default();
        for _ in 0..20 {
            assert!(state.allow("auth-login", "127.0.0.1", 20, 100));
        }
        assert!(!state.allow("auth-login", "127.0.0.1", 20, 159));
        assert!(state.allow("auth-login", "127.0.0.1", 20, 160));
        assert!(state.allow("refresh-token", "127.0.0.1", 30, 100));
        for i in 0..MAX_RATE_KEYS {
            let _ = state.allow("auth-login", &format!("peer-{i}"), 20, 200);
        }
        assert!(!state.allow("auth-login", "extra-peer", 20, 200));
        assert!(state.allow("auth-login", "extra-peer", 20, 260));
    }
    #[test]
    fn refresh_ttl_revoke_family_and_resource_caps_fail_closed() {
        let state = AuthState::default();
        let (token, _) = state.issue(7, 42, "", None, 100, false).unwrap();
        assert!(matches!(
            state.consume(&token, 100 + REFRESH_TTL_SECONDS),
            Err(SessionError::Expired)
        ));
        let (prior, first) = state.issue(7, 42, "", None, 199, false).unwrap();
        let rotation = state.consume(&prior, 200).unwrap();
        let (token, _) = state.issue(7, 42, "", Some(&rotation), 200, false).unwrap();
        state.revoke_family(&first.family).unwrap();
        assert!(matches!(
            state.consume(&token, 201),
            Err(SessionError::Invalid)
        ));
        for _ in 0..MAX_USER_SESSIONS {
            state.issue(7, 42, "", None, 300, false).unwrap();
        }
        assert!(matches!(
            state.issue(7, 42, "", None, 300, false),
            Err(SessionError::Capacity)
        ));
        for id in 0..(MAX_SESSIONS - MAX_USER_SESSIONS) {
            state
                .issue(id as i64 + 100, 42, "", None, 300, false)
                .unwrap();
        }
        assert!(matches!(
            state.issue(99999, 42, "", None, 300, false),
            Err(SessionError::Capacity)
        ));
        assert!(
            state
                .issue(99999, 42, "", None, 300 + REFRESH_TTL_SECONDS, false)
                .is_ok()
        );
    }
    #[test]
    fn concurrent_refresh_consumers_have_exactly_one_winner_and_debug_is_redacted() {
        let state = std::sync::Arc::new(AuthState::default());
        let (token, session) = state
            .issue(7, 42, "private-binding", None, 100, false)
            .unwrap();
        let debug = format!("{session:?}");
        assert!(!debug.contains("private-binding"));
        assert!(!debug.contains(&session.family));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let state = state.clone();
                let token = token.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    state.consume(&token, 101).is_ok()
                })
            })
            .collect();
        assert_eq!(
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .filter(|v| *v)
                .count(),
            1
        );
    }
    #[test]
    fn revocation_during_refresh_cannot_recreate_a_removed_session() {
        let state = AuthState::default();
        let (token, _) = state.issue(7, 42, "", None, 100, false).unwrap();
        let (other, _) = state.issue(8, 43, "", None, 100, false).unwrap();
        let pending = state.consume(&token, 101).unwrap();
        let unrelated = state.consume(&other, 101).unwrap();
        // The HTTP handler awaits the database here. Unbinding a provider
        // does not change the credential version, but revokes all refreshes.
        state.revoke_user(7).unwrap();
        assert!(
            matches!(
                state.issue(7, 42, "", Some(&pending), 102, false),
                Err(SessionError::Invalid)
            ),
            "an in-flight refresh survived user revocation"
        );
        assert!(state.issue(8, 43, "", Some(&unrelated), 102, false).is_ok());
        assert!(state.issue(7, 42, "", None, 103, false).is_ok());
    }
    #[test]
    fn pending_refreshes_burn_on_cancellation_and_rotate_only_once() {
        let state = AuthState::default();
        let (token, first) = state.issue(7, 42, "", None, 100, true).unwrap();
        let pending = state.consume(&token, 101).unwrap();
        assert!(matches!(
            state.consume(&token, 101),
            Err(SessionError::Invalid)
        ));
        let (fresh, session) = state.issue(7, 42, "", Some(&pending), 101, true).unwrap();
        assert!(session.family == first.family);
        assert!(matches!(
            state.issue(7, 42, "", Some(&pending), 101, true),
            Err(SessionError::Invalid)
        ));
        drop(pending);
        drop(state.consume(&fresh, 102).unwrap());
        assert!(state.inner.lock().unwrap().sessions.is_empty());
        assert!(matches!(
            state.consume(&fresh, 103),
            Err(SessionError::Invalid)
        ));
    }
    #[test]
    fn issued_refresh_is_real_and_atomic_single_use() {
        let state = AuthState::default();
        let issued = state.issue(7, 42, "binding", None, 100, false);
        assert!(
            issued.is_ok(),
            "real refresh session must be stored: {issued:?}"
        );
        let (token, session) = issued.unwrap();
        assert!(token.starts_with("rt_"));
        assert_eq!(token.len(), 67);
        assert_eq!(session.family.len(), 32);
        assert_eq!(state.consume(&token, 101).unwrap().session.user_id, 7);
        assert!(matches!(
            state.consume(&token, 101),
            Err(SessionError::Invalid)
        ));
    }
}
