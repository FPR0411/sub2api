//! TOTP login state and the Go AES-GCM secret format.
use crate::refresh::{SessionError, random_hex};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{aead, hmac};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const LOGIN_TTL: u64 = 300;
const ATTEMPT_TTL: u64 = 900;
const MAX_ATTEMPTS: u8 = 5;
const MAX_CHALLENGES: usize = 1_024;
const MAX_USER_CHALLENGES: usize = 8;
const MAX_ATTEMPT_USERS: usize = 1_024;

type TokenHash = [u8; 32];

#[derive(Clone, Copy)]
pub(super) struct Challenge {
    pub user_id: i64,
    pub version: i64,
    expires_at: u64,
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
        if valid {
            state.challenges.remove(&hash);
            state.attempts.remove(&challenge.user_id);
            return Ok(());
        }
        state.attempts.retain(|_, (_, expires)| *expires > now);
        if state.attempts.len() >= MAX_ATTEMPT_USERS
            && !state.attempts.contains_key(&challenge.user_id)
        {
            return Err(ChallengeError::Unavailable);
        }
        let attempt = state.attempts.entry(challenge.user_id).or_default();
        attempt.0 += 1;
        attempt.1 = now.saturating_add(ATTEMPT_TTL);
        Err(ChallengeError::WrongCode)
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
        let challenge = *self
            .challenges
            .get(hash)
            .filter(|entry| entry.expires_at > now)
            .ok_or(ChallengeError::Invalid)?;
        if self
            .attempts
            .get(&challenge.user_id)
            .is_some_and(|(count, expires)| *expires > now && *count >= MAX_ATTEMPTS)
        {
            return Err(ChallengeError::TooManyAttempts);
        }
        Ok(challenge)
    }
}

fn token_hash(token: &str) -> Option<TokenHash> {
    (token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| Sha256::digest(token.as_bytes()).into())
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
