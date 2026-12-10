#![forbid(unsafe_code)]
//! Pure pinned-source authentication primitives; no HTTP, password, DB or Redis implementation.

pub mod password;

use base64::{Engine as _, engine::general_purpose};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const MAX_TOKEN_BYTES: usize = 8192;

/// Secret material is deliberately absent from Debug output.
pub struct JwtSecret(Vec<u8>);
impl JwtSecret {
    pub fn new(secret: impl AsRef<[u8]>) -> Self {
        Self(secret.as_ref().to_vec())
    }
}
impl std::fmt::Debug for JwtSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JwtSecret([REDACTED])")
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct JwtClaims {
    pub user_id: i64,
    pub email: String,
    pub role: String,
    pub token_version: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bnd: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub iss: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sub: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aud: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub jti: String,
}

impl std::fmt::Debug for JwtClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JwtClaims([REDACTED])")
    }
}

impl<'de> Deserialize<'de> for JwtClaims {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ClaimsVisitor;
        impl<'de> serde::de::Visitor<'de> for ClaimsVisitor {
            type Value = JwtClaims;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JWT claims object or null")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(JwtClaims::default())
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut claims = JwtClaims::default();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    // encoding/json matches case-insensitively and accepts duplicate fields,
                    // applying the last non-null scalar value in wire order.
                    let key = key.to_ascii_lowercase();
                    let error = || serde::de::Error::custom("invalid JWT claim type");
                    match key.as_str() {
                        "user_id" | "token_version" => {
                            if !value.is_null() {
                                let n = value.as_i64().ok_or_else(error)?;
                                if key == "user_id" {
                                    claims.user_id = n;
                                } else {
                                    claims.token_version = n;
                                }
                            }
                        }
                        "email" | "role" | "sid" | "bnd" | "iss" | "sub" | "jti" => {
                            if !value.is_null() {
                                let s = value.as_str().ok_or_else(error)?.to_owned();
                                match key.as_str() {
                                    "email" => claims.email = s,
                                    "role" => claims.role = s,
                                    "sid" => claims.sid = s,
                                    "bnd" => claims.bnd = s,
                                    "iss" => claims.iss = s,
                                    "sub" => claims.sub = s,
                                    _ => claims.jti = s,
                                }
                            }
                        }
                        "exp" | "nbf" | "iat" => {
                            let date = numeric_date(&value).map_err(serde::de::Error::custom)?;
                            match key.as_str() {
                                "exp" => claims.exp = date,
                                "nbf" => claims.nbf = date,
                                _ => claims.iat = date,
                            }
                        }
                        "aud" => match value {
                            serde_json::Value::Null => {}
                            serde_json::Value::String(s) => claims.aud = vec![s],
                            serde_json::Value::Array(values) => {
                                claims.aud = values
                                    .into_iter()
                                    .map(|v| v.as_str().map(str::to_owned).ok_or_else(error))
                                    .collect::<Result<_, _>>()?;
                            }
                            _ => return Err(error()),
                        },
                        _ => {}
                    }
                }
                Ok(claims)
            }
        }
        deserializer.deserialize_any(ClaimsVisitor)
    }
}

fn numeric_date(value: &serde_json::Value) -> Result<Option<i64>, &'static str> {
    if value.is_null() {
        return Ok(None);
    }
    // jwt.NumericDate decodes through float64 and truncates time to seconds.
    let number = match value {
        serde_json::Value::Number(n) => n.clone(),
        serde_json::Value::String(s) => {
            serde_json::from_str::<serde_json::Number>(s).map_err(|_| "invalid numeric date")?
        }
        _ => return Err("invalid numeric date"),
    };
    let seconds = number.as_f64().ok_or("invalid numeric date")?.floor();
    // Go float-to-int conversions outside this representable range are implementation
    // dependent. Deliberately fail closed rather than silently wrapping a time constraint.
    if !seconds.is_finite() || seconds < i64::MIN as f64 || seconds >= 9223372036854775808.0 {
        return Err("numeric date out of range");
    }
    Ok(Some(seconds as i64))
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("token too large")]
    TokenTooLarge,
    #[error("invalid token")]
    InvalidToken,
    #[error("token has expired")]
    Expired { claims: Box<JwtClaims> },
}

/// Checks cumulative raw textual and audience element framing budget before serialization.
pub fn check_claims_budget(claims: &JwtClaims) -> Result<(), JwtError> {
    // Even empty audience elements need quotes and commas. This check avoids
    // walking a huge caller-provided list before the serialized writer cap.
    let mut bytes = claims
        .aud
        .len()
        .checked_mul(3)
        .ok_or(JwtError::TokenTooLarge)?;
    if bytes > MAX_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge);
    }
    for value in [
        &claims.email,
        &claims.role,
        &claims.sid,
        &claims.bnd,
        &claims.iss,
        &claims.sub,
        &claims.jti,
    ]
    .into_iter()
    .chain(claims.aud.iter())
    {
        bytes = bytes
            .checked_add(value.len())
            .ok_or(JwtError::TokenTooLarge)?;
        if bytes > MAX_TOKEN_BYTES {
            return Err(JwtError::TokenTooLarge);
        }
    }
    Ok(())
}

struct BoundedJsonWriter {
    bytes: Vec<u8>,
    exceeded: bool,
}
impl std::io::Write for BoundedJsonWriter {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        if input.len() > MAX_TOKEN_BYTES - self.bytes.len() {
            self.exceeded = true;
            return Err(std::io::Error::other("JWT JSON exceeds byte budget"));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Emits only HS256. Caller supplies the complete claims and explicit clock.
pub fn sign_hs256(claims: &JwtClaims, secret: &JwtSecret) -> Result<String, JwtError> {
    check_claims_budget(claims)?;
    let mut writer = BoundedJsonWriter {
        bytes: Vec::with_capacity(MAX_TOKEN_BYTES),
        exceeded: false,
    };
    if serde_json::to_writer(&mut writer, claims).is_err() {
        return Err(if writer.exceeded {
            JwtError::TokenTooLarge
        } else {
            JwtError::InvalidToken
        });
    }
    let payload = String::from_utf8(writer.bytes).map_err(|_| JwtError::InvalidToken)?;
    // Go encoding/json escapes HTML and these two Unicode separators by default.
    let payload = payload
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let input = format!(
        "{}.{}",
        general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#),
        general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret.0).map_err(|_| JwtError::InvalidToken)?;
    mac.update(input.as_bytes());
    let token = format!(
        "{input}.{}",
        general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    );
    if token.len() > MAX_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge);
    }
    Ok(token)
}
/// Validates a token at the supplied UNIX second. Does not authorize a user.
/// Registered `exp` and `nbf` are optional in the pinned Go parser. `iat`,
/// issuer, subject and audience are type-checked, not policy-validated there.
pub fn validate_jwt(token: &str, secret: &JwtSecret, now: i64) -> Result<JwtClaims, JwtError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge);
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::InvalidToken);
    };
    let decoded_header = decode_segment(header)?;
    let header_value: serde_json::Value =
        serde_json::from_slice(&decoded_header).map_err(|_| JwtError::InvalidToken)?;
    let algorithm = header_value
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or(JwtError::InvalidToken)?;
    let signature = decode_segment(signature)?;
    let input = format!("{header}.{payload}");
    macro_rules! verify {
        ($digest:ty) => {{
            let mut mac =
                Hmac::<$digest>::new_from_slice(&secret.0).map_err(|_| JwtError::InvalidToken)?;
            mac.update(input.as_bytes());
            mac.verify_slice(&signature)
                .map_err(|_| JwtError::InvalidToken)?;
        }};
    }
    match algorithm {
        "HS256" => verify!(Sha256),
        "HS384" => verify!(Sha384),
        "HS512" => verify!(Sha512),
        _ => return Err(JwtError::InvalidToken),
    }
    let claims: JwtClaims =
        serde_json::from_slice(&decode_segment(payload)?).map_err(|_| JwtError::InvalidToken)?;
    if claims.exp.is_some_and(|exp| now >= exp) {
        return Err(JwtError::Expired {
            claims: Box::new(claims),
        });
    }
    if claims.nbf.is_some_and(|nbf| now < nbf) {
        return Err(JwtError::InvalidToken);
    }
    Ok(claims)
}

fn decode_segment(segment: &str) -> Result<Vec<u8>, JwtError> {
    let config = general_purpose::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true);
    let engine = general_purpose::GeneralPurpose::new(&base64::alphabet::URL_SAFE, config);
    // Go base64 ignores CR/LF but not spaces, and rejects padding in RawURLEncoding.
    let segment = segment.replace(['\r', '\n'], "");
    engine.decode(segment).map_err(|_| JwtError::InvalidToken)
}

/// Go TrimSpace's Unicode White_Space set, not Rust's expanding full lowercase.
fn trim_go(value: &str) -> &str {
    value.trim_matches(char::is_whitespace)
}
pub fn normalize_email(email: &str) -> String {
    // Go unicode.ToLower maps one scalar to one scalar (unlike full case folding).
    trim_go(email)
        .chars()
        .map(|c| {
            if c == '\u{130}' {
                'i'
            } else {
                c.to_lowercase().next().unwrap_or(c)
            }
        })
        .collect()
}
pub fn derived_token_version(email: &str, password_hash: &str, base: i64) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(normalize_email(email).as_bytes());
    hasher.update(b"\n");
    hasher.update(password_hash.as_bytes());
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    base ^ ((u64::from_be_bytes(first) & 0x7fff_ffff_ffff_ffff) as i64)
}
pub fn session_binding_hash(ip: &str, user_agent: &str) -> String {
    let (ip, ua) = (trim_go(ip), trim_go(user_agent));
    if ip.is_empty() && ua.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    hasher.update(ip.as_bytes());
    hasher.update(b"\n");
    hasher.update(ua.as_bytes());
    hex_lower(&hasher.finalize()[..16])
}
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 15) as usize] as char);
    }
    result
}

/// Generates access claims without random generation or hidden time inputs.
#[allow(clippy::too_many_arguments)]
pub fn access_claims(
    user_id: i64,
    email: &str,
    role: &str,
    token_version: i64,
    sid: &str,
    bnd: &str,
    now: i64,
    lifetime_seconds: i64,
) -> Result<JwtClaims, JwtError> {
    let exp = now
        .checked_add(lifetime_seconds)
        .ok_or(JwtError::InvalidToken)?;
    Ok(JwtClaims {
        user_id,
        email: email.into(),
        role: role.into(),
        token_version,
        sid: sid.into(),
        bnd: bnd.into(),
        exp: Some(exp),
        nbf: Some(now),
        iat: Some(now),
        ..JwtClaims::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hs256_signing_roundtrip_and_expiry_boundary() {
        let secret = JwtSecret::new("synthetic-test-secret-only-not-a-production-secret");
        let claims = access_claims(
            7,
            "alice@example.test",
            "user",
            42,
            "session",
            "",
            1700000000,
            60,
        )
        .unwrap();
        let result = sign_hs256(&claims, &secret);
        assert!(
            result.is_ok(),
            "HS256 signing must produce a real signed token, got {result:?}"
        );
        let token = result.unwrap();
        assert_eq!(
            validate_jwt(&token, &secret, 1700000059),
            Ok(claims.clone())
        );
        assert_eq!(
            validate_jwt(&token, &secret, 1700000060),
            Err(JwtError::Expired {
                claims: Box::new(claims)
            })
        );
    }
}
