//! TOTP login, enrollment and the Go AES-GCM secret format.
use crate::refresh::{SessionError, random_hex};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{aead, hmac};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const LOGIN_TTL: u64 = 300;
pub(super) const SETUP_TTL: u64 = 300;
const MAX_SETUPS: usize = 1_024;
const ATTEMPT_TTL: u64 = 900;
const MAX_ATTEMPTS: u8 = 5;
const MAX_CHALLENGES: usize = 1_024;
const MAX_USER_CHALLENGES: usize = 8;
const MAX_ATTEMPT_USERS: usize = 1_024;
pub(super) const STEP_UP_TTL: u64 = 900;
const MAX_STEP_UP_GRANTS: usize = 1_024;

type TokenHash = [u8; 32];

#[derive(Clone)]
pub(super) struct Challenge {
    pub pending: Option<std::sync::Arc<crate::auth_http::pending_bind_login::Continuation>>,
    pub user_id: i64,
    pub version: i64,
    pub expires_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ChallengeError {
    Invalid,
    WrongCode,
    TooManyAttempts,
    Unavailable,
}

#[derive(Default)]
struct LoginState {
    challenges: HashMap<TokenHash, Challenge>,
    attempts: HashMap<i64, (u8, u64)>,
    setups: HashMap<i64, Setup>,
    step_up_grants: HashMap<StepUpKey, u64>,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(super) struct StepUpKey {
    user_id: i64,
    digest: TokenHash,
}

impl StepUpKey {
    pub fn new(user_id: i64, version: i64, sid: &str, encrypted: &str) -> Self {
        let mut digest = Sha256::new();
        digest.update(version.to_be_bytes());
        digest.update(Sha256::digest(sid.as_bytes()));
        digest.update(Sha256::digest(encrypted.as_bytes()));
        Self {
            user_id,
            digest: digest.finalize().into(),
        }
    }
}

struct Setup {
    token: TokenHash,
    version: i64,
    expires_at: u64,
    encrypted: String,
    failures: u8,
}

pub(super) struct TotpLogin {
    key: aead::LessSafeKey,
    state: Mutex<LoginState>,
}

impl TotpLogin {
    pub fn new(key: &[u8; 32]) -> Result<Self, SessionError> {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, key)
            .map_err(|_| SessionError::Unavailable)?;
        Ok(Self {
            key: aead::LessSafeKey::new(key),
            state: Mutex::default(),
        })
    }

    pub fn issue(&self, user_id: i64, version: i64, now: u64) -> Result<String, SessionError> {
        self.issue_for(user_id, version, now, None)
    }

    pub fn issue_for(
        &self,
        user_id: i64,
        version: i64,
        now: u64,
        pending: Option<std::sync::Arc<crate::auth_http::pending_bind_login::Continuation>>,
    ) -> Result<String, SessionError> {
        let token = random_hex::<32>()?;
        let hash = token_hash(&token).ok_or(SessionError::Unavailable)?;
        let mut state = self.state.lock().map_err(|_| SessionError::Unavailable)?;
        state
            .challenges
            .retain(|_, challenge| challenge.expires_at > now);
        if state.challenges.len() >= MAX_CHALLENGES
            || state
                .challenges
                .values()
                .filter(|entry| entry.user_id == user_id)
                .count()
                >= MAX_USER_CHALLENGES
            || state.challenges.contains_key(&hash)
        {
            return Err(SessionError::Capacity);
        }
        state.challenges.insert(
            hash,
            Challenge {
                pending,
                user_id,
                version,
                expires_at: now.saturating_add(LOGIN_TTL),
            },
        );
        Ok(token)
    }

    pub fn lookup(&self, token: &str, now: u64) -> Result<Challenge, ChallengeError> {
        let hash = token_hash(token).ok_or(ChallengeError::Invalid)?;
        let state = self.state.lock().map_err(|_| ChallengeError::Unavailable)?;
        state.live_challenge(&hash, now)
    }

    pub fn finish(&self, token: &str, now: u64, valid: bool) -> Result<(), ChallengeError> {
        let hash = token_hash(token).ok_or(ChallengeError::Invalid)?;
        let mut state = self.state.lock().map_err(|_| ChallengeError::Unavailable)?;
        let challenge = state.live_challenge(&hash, now)?;
        state.record_attempt(challenge.user_id, now, valid)?;
        state.challenges.remove(&hash);
        Ok(())
    }

    pub fn grant_step_up(
        &self,
        key: StepUpKey,
        now: u64,
        valid: bool,
    ) -> Result<(), ChallengeError> {
        let mut state = self.state.lock().map_err(|_| ChallengeError::Unavailable)?;
        state.check_attempts(key.user_id, now)?;
        state.record_attempt(key.user_id, now, valid)?;
        state.step_up_grants.retain(|_, expires| *expires > now);
        if state.step_up_grants.len() >= MAX_STEP_UP_GRANTS
            && !state.step_up_grants.contains_key(&key)
        {
            return Err(ChallengeError::Unavailable);
        }
        state
            .step_up_grants
            .insert(key, now.saturating_add(STEP_UP_TTL));
        Ok(())
    }

    pub fn has_step_up(&self, key: StepUpKey, now: u64) -> Result<bool, ChallengeError> {
        let state = self.state.lock().map_err(|_| ChallengeError::Unavailable)?;
        Ok(state
            .step_up_grants
            .get(&key)
            .is_some_and(|expires| *expires > now))
    }

    pub fn issue_setup(
        &self,
        user_id: i64,
        version: i64,
        now: u64,
    ) -> Result<(Zeroizing<String>, String), SessionError> {
        let token = random_hex::<32>()?;
        let token_digest = token_hash(&token).ok_or(SessionError::Unavailable)?;
        let mut random = Zeroizing::new([0u8; 20]);
        getrandom::fill(random.as_mut()).map_err(|_| SessionError::Unavailable)?;
        let secret = encode_base32(&random[..]);
        let encrypted = self.seal(&secret).map_err(|_| SessionError::Unavailable)?;
        let mut state = self.state.lock().map_err(|_| SessionError::Unavailable)?;
        state.setups.retain(|_, setup| setup.expires_at > now);
        if state.setups.len() >= MAX_SETUPS && !state.setups.contains_key(&user_id) {
            return Err(SessionError::Capacity);
        }
        state.setups.insert(
            user_id,
            Setup {
                token: token_digest,
                version,
                expires_at: now.saturating_add(SETUP_TTL),
                encrypted,
                failures: 0,
            },
        );
        Ok((secret, token))
    }

    pub fn finish_setup(
        &self,
        user_id: i64,
        version: i64,
        token: &str,
        code: &str,
        now: u64,
    ) -> Result<String, ChallengeError> {
        let digest = token_hash(token).ok_or(ChallengeError::Invalid)?;
        let mut state = self.state.lock().map_err(|_| ChallengeError::Unavailable)?;
        let setup = state
            .setups
            .get_mut(&user_id)
            .filter(|setup| {
                setup.version == version
                    && setup.expires_at > now
                    && bool::from(setup.token.ct_eq(&digest))
            })
            .ok_or(ChallengeError::Invalid)?;
        if setup.failures >= MAX_ATTEMPTS {
            return Err(ChallengeError::TooManyAttempts);
        }
        let valid = self
            .verify(&setup.encrypted, code, now)
            .map_err(|_| ChallengeError::Unavailable)?;
        if !valid {
            setup.failures += 1;
            return Err(ChallengeError::WrongCode);
        }
        Ok(state
            .setups
            .remove(&user_id)
            .expect("setup still held under the lock")
            .encrypted)
    }

    fn seal(&self, secret: &str) -> Result<String, ring::error::Unspecified> {
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|_| ring::error::Unspecified)?;
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            nonce_bytes.len() + secret.len() + self.key.algorithm().tag_len(),
        ));
        bytes.extend_from_slice(&nonce_bytes);
        bytes.extend_from_slice(secret.as_bytes());
        let tag = self.key.seal_in_place_separate_tag(
            nonce,
            aead::Aad::empty(),
            &mut bytes[nonce_bytes.len()..],
        )?;
        bytes.extend_from_slice(tag.as_ref());
        Ok(STANDARD.encode(bytes.as_slice()))
    }

    pub fn verify(
        &self,
        encrypted: &str,
        code: &str,
        now: u64,
    ) -> Result<bool, ring::error::Unspecified> {
        if encrypted.len() > 512 {
            return Err(ring::error::Unspecified);
        }
        let mut bytes = Zeroizing::new(
            STANDARD
                .decode(encrypted)
                .map_err(|_| ring::error::Unspecified)?,
        );
        if bytes.len() < 12 + 16 {
            return Err(ring::error::Unspecified);
        }
        let (nonce, ciphertext) = bytes.split_at_mut(12);
        let plaintext = self.key.open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce)?,
            aead::Aad::empty(),
            ciphertext,
        )?;
        let secret = decode_base32(plaintext).ok_or(ring::error::Unspecified)?;
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
        let counter = now / 30;
        let mut valid = subtle::Choice::from(0);
        for step in [counter, counter.saturating_sub(1), counter + 1] {
            let tag = hmac::sign(&key, &step.to_be_bytes());
            let mac = tag.as_ref();
            let offset = usize::from(mac[19] & 0xf);
            let digest = u32::from_be_bytes(
                mac[offset..offset + 4]
                    .try_into()
                    .expect("four bytes in SHA-1"),
            );
            let otp = format!("{:06}", (digest & 0x7fff_ffff) % 1_000_000);
            valid |= otp.as_bytes().ct_eq(code.as_bytes());
        }
        Ok(bool::from(valid))
    }
}

impl LoginState {
    fn live_challenge(&self, hash: &TokenHash, now: u64) -> Result<Challenge, ChallengeError> {
        let challenge = self
            .challenges
            .get(hash)
            .filter(|entry| entry.expires_at > now)
            .cloned()
            .ok_or(ChallengeError::Invalid)?;
        self.check_attempts(challenge.user_id, now)?;
        Ok(challenge)
    }

    fn check_attempts(&self, user_id: i64, now: u64) -> Result<(), ChallengeError> {
        if self
            .attempts
            .get(&user_id)
            .is_some_and(|(count, expires)| *expires > now && *count >= MAX_ATTEMPTS)
        {
            return Err(ChallengeError::TooManyAttempts);
        }
        Ok(())
    }

    fn record_attempt(
        &mut self,
        user_id: i64,
        now: u64,
        valid: bool,
    ) -> Result<(), ChallengeError> {
        if valid {
            self.attempts.remove(&user_id);
            return Ok(());
        }
        self.attempts.retain(|_, (_, expires)| *expires > now);
        if self.attempts.len() >= MAX_ATTEMPT_USERS && !self.attempts.contains_key(&user_id) {
            return Err(ChallengeError::Unavailable);
        }
        let attempt = self.attempts.entry(user_id).or_default();
        attempt.0 += 1;
        attempt.1 = now.saturating_add(ATTEMPT_TTL);
        Err(ChallengeError::WrongCode)
    }
}

fn token_hash(token: &str) -> Option<TokenHash> {
    (token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| Sha256::digest(token.as_bytes()).into())
}

fn encode_base32(input: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut encoded = Zeroizing::new(String::with_capacity((input.len() * 8).div_ceil(5)));
    let mut buffer = 0u16;
    let mut bits = 0;
    for &byte in input {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            encoded.push(char::from(ALPHABET[usize::from((buffer >> bits) & 31)]));
        }
    }
    if bits > 0 {
        encoded.push(char::from(
            ALPHABET[usize::from((buffer << (5 - bits)) & 31)],
        ));
    }
    encoded
}

// Go's OTP library decodes case-insensitive RFC 4648 base32 and accepts omitted padding.
fn decode_base32(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let input = std::str::from_utf8(input)
        .ok()?
        .trim()
        .trim_end_matches('=');
    if input.is_empty() || matches!(input.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut result = Zeroizing::new(Vec::with_capacity(input.len() * 5 / 8));
    let mut buffer = 0u16;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            result.push((buffer >> bits) as u8);
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_tokens_expire_replace_and_check_owner_and_credential_version() {
        let totp = TotpLogin::new(&[0x42; 32]).unwrap();
        let (_, old) = totp.issue_setup(7, 13, 100).unwrap();
        let (_, token) = totp.issue_setup(7, 13, 101).unwrap();
        for (owner, version, candidate, now) in [
            (7, 13, &old, 102),
            (8, 13, &token, 102),
            (7, 14, &token, 102),
            (7, 13, &token, 401),
        ] {
            assert_eq!(
                totp.finish_setup(owner, version, candidate, "xxxxxx", now),
                Err(ChallengeError::Invalid)
            );
        }
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(
                totp.finish_setup(7, 13, &token, "xxxxxx", 102),
                Err(ChallengeError::WrongCode)
            );
        }
        assert_eq!(
            totp.finish_setup(7, 13, &token, "xxxxxx", 102),
            Err(ChallengeError::TooManyAttempts)
        );
    }

    #[test]
    fn step_up_expires_and_shares_wrong_code_attempts_with_login() {
        let totp = TotpLogin::new(&[0x42; 32]).unwrap();
        let key = StepUpKey::new(7, 13, "first", "enrollment");
        let login = totp.issue(7, 13, 100).unwrap();
        assert_eq!(
            totp.finish(&login, 100, false),
            Err(ChallengeError::WrongCode)
        );
        for _ in 1..MAX_ATTEMPTS {
            assert_eq!(
                totp.grant_step_up(key, 101, false),
                Err(ChallengeError::WrongCode)
            );
        }
        assert_eq!(
            totp.grant_step_up(key, 102, true),
            Err(ChallengeError::TooManyAttempts)
        );
        assert_eq!(
            totp.lookup(&login, 102).err(),
            Some(ChallengeError::TooManyAttempts)
        );
        let granted_at = 101 + ATTEMPT_TTL;
        assert!(totp.grant_step_up(key, granted_at, true).is_ok());
        assert!(totp.has_step_up(key, granted_at + STEP_UP_TTL - 1).unwrap());
        assert!(!totp.has_step_up(key, granted_at + STEP_UP_TTL).unwrap());
        for other in [
            StepUpKey::new(8, 13, "first", "enrollment"),
            StepUpKey::new(7, 14, "first", "enrollment"),
            StepUpKey::new(7, 13, "second", "enrollment"),
            StepUpKey::new(7, 13, "first", "replacement"),
        ] {
            assert!(!totp.has_step_up(other, granted_at).unwrap());
        }
    }

    #[test]
    fn go_ciphertext_and_rfc_totp_window_are_compatible() {
        let login = TotpLogin::new(&[0x42; 32]).unwrap();
        let encrypted =
            "AAAAAAAAAAAAAAAAs/elvRvCx7HeFnhbYMT/AJa7vDZ/ZOnti2Hdqc9BUWS0cfOsgFDYJQQpj1fQiHvk";
        assert!(login.verify(encrypted, "287082", 59).unwrap());
        assert!(login.verify(encrypted, "287082", 60).unwrap());
        assert!(!login.verify(encrypted, "287082", 90).unwrap());
        assert!(
            TotpLogin::new(&[0; 32])
                .unwrap()
                .verify(encrypted, "287082", 59)
                .is_err()
        );
    }

    #[test]
    fn attempts_are_shared_across_challenges_and_expire() {
        let login = TotpLogin::new(&[0x42; 32]).unwrap();
        let first = login.issue(1, 12, 100).unwrap();
        let second = login.issue(1, 12, 100).unwrap();
        let other = login.issue(2, 13, 100).unwrap();
        for token in [&first, &second, &first, &second, &first] {
            assert_eq!(
                login.finish(token, 101, false),
                Err(ChallengeError::WrongCode)
            );
        }
        assert_eq!(
            login.finish(&second, 101, true),
            Err(ChallengeError::TooManyAttempts)
        );
        assert!(login.finish(&other, 101, true).is_ok());
        assert_eq!(
            login.finish(&other, 101, true),
            Err(ChallengeError::Invalid)
        );
        assert_eq!(
            login.finish(&first, 400, true),
            Err(ChallengeError::Invalid)
        );
        let fresh = login.issue(1, 12, 1_000).unwrap();
        assert_eq!(
            login.finish(&fresh, 1_000, true),
            Err(ChallengeError::TooManyAttempts)
        );
        assert!(login.finish(&fresh, 1_001, true).is_ok());
    }
}
