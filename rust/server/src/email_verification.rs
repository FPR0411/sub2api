//! Bounded email verification with a numeric loopback SMTP transport.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Semaphore,
};
use zeroize::Zeroizing;

const CODE_TTL: u64 = 900;
pub(super) const COOLDOWN: u64 = 60;
const MAX_ATTEMPTS: u8 = 5;
const MAX_CODES: usize = 1_024;
const SMTP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum EmailError {
    Unconfigured,
    Unavailable,
    Cooldown,
    InvalidCode,
    TooManyAttempts,
}

struct Entry {
    code: Zeroizing<[u8; 6]>,
    version: i64,
    issued_at: u64,
    attempts: u8,
    delivered: bool,
    reserved: bool,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum CodeKey {
    Totp(i64),
    // Registration and identity binding use the same exact mailbox code in Go.
    Mailbox(String),
}

fn mailbox_key(email: &str) -> CodeKey {
    // The mailbox must be the same address that received the code. Alias
    // normalization belongs to duplicate detection, not proof of ownership.
    CodeKey::Mailbox(email.to_ascii_lowercase())
}

pub(super) struct EmailVerification {
    codes: Mutex<HashMap<CodeKey, Entry>>,
    sends: Semaphore,
}

/// A checked code remains in its original bounded slot. While reserved it
/// cannot be consumed, expired out of the map, or replaced by a resend.
/// No mutex is held during caller work. Dropping an uncommitted reservation
/// restores availability, not the TTL or the failed-attempt budget.
#[must_use]
pub(super) struct MailboxProof<'a> {
    cache: &'a EmailVerification,
    key: Option<CodeKey>,
}
impl MailboxProof<'_> {
    pub(super) fn consume(mut self, recipient: &str, now: u64) -> Result<(), EmailError> {
        let mut entries = self
            .cache
            .codes
            .lock()
            .map_err(|_| EmailError::Unavailable)?;
        let key = self.key.as_ref().ok_or(EmailError::Unavailable)?;
        // A hold prevents replacement, not expiry. Check the original slot and
        // exact mailbox again after any waits, without charging another attempt.
        if key != &mailbox_key(recipient)
            || !entries.get(key).is_some_and(|entry| {
                entry.reserved
                    && entry.delivered
                    && entry.version == 0
                    && entry.attempts < MAX_ATTEMPTS
                    && now
                        .checked_sub(entry.issued_at)
                        .is_some_and(|age| age < CODE_TTL)
            })
        {
            return Err(EmailError::InvalidCode);
        }
        // Disarm Drop before releasing the mutex. A subsequent issuance for
        // this mailbox must never be unlocked by the previous consumer.
        let key = self.key.take().ok_or(EmailError::Unavailable)?;
        entries.remove(&key).ok_or(EmailError::Unavailable)?;
        Ok(())
    }
}
impl Drop for MailboxProof<'_> {
    fn drop(&mut self) {
        if let Some(key) = &self.key
            && let Ok(mut entries) = self.cache.codes.lock()
            && let Some(entry) = entries.get_mut(key)
        {
            entry.reserved = false;
        }
    }
}

impl Default for EmailVerification {
    fn default() -> Self {
        Self {
            codes: Mutex::default(),
            sends: Semaphore::new(2),
        }
    }
}

impl EmailVerification {
    pub async fn send(
        &self,
        user_id: i64,
        version: i64,
        smtp: Smtp,
        recipient: &str,
        now: u64,
    ) -> Result<(), EmailError> {
        self.send_code(CodeKey::Totp(user_id), version, smtp, recipient, now)
            .await
    }

    pub async fn send_mailbox(
        &self,
        smtp: Smtp,
        recipient: &str,
        now: u64,
    ) -> Result<(), EmailError> {
        self.send_code(mailbox_key(recipient), 0, smtp, recipient, now)
            .await
    }

    async fn send_code(
        &self,
        key: CodeKey,
        version: i64,
        smtp: Smtp,
        recipient: &str,
        now: u64,
    ) -> Result<(), EmailError> {
        if !valid_address(recipient) {
            return Err(EmailError::Unavailable);
        }
        let _permit = self
            .sends
            .try_acquire()
            .map_err(|_| EmailError::Unavailable)?;
        let code = self.issue(&key, version, now)?;
        tokio::time::timeout(SMTP_TIMEOUT, smtp.deliver(recipient, &code))
            .await
            .map_err(|_| EmailError::Unavailable)??;
        let mut codes = self.codes.lock().map_err(|_| EmailError::Unavailable)?;
        let entry = codes
            .get_mut(&key)
            .filter(|entry| entry.issued_at == now && entry.version == version)
            .ok_or(EmailError::Unavailable)?;
        entry.delivered = true;
        Ok(())
    }

    fn issue(
        &self,
        key: &CodeKey,
        version: i64,
        now: u64,
    ) -> Result<Zeroizing<[u8; 6]>, EmailError> {
        let mut codes = self.codes.lock().map_err(|_| EmailError::Unavailable)?;
        codes.retain(|_, entry| entry.reserved || now.saturating_sub(entry.issued_at) < CODE_TTL);
        if codes
            .get(key)
            .is_some_and(|entry| entry.reserved || now.saturating_sub(entry.issued_at) < COOLDOWN)
        {
            return Err(EmailError::Cooldown);
        }
        let entries = codes
            .keys()
            .filter(|candidate| match key {
                CodeKey::Totp(_) => matches!(candidate, CodeKey::Totp(_)),
                CodeKey::Mailbox(_) => matches!(candidate, CodeKey::Mailbox(_)),
            })
            .count();
        if entries >= MAX_CODES && !codes.contains_key(key) {
            return Err(EmailError::Unavailable);
        }
        let mut code = Zeroizing::new([0; 6]);
        for digit in code.iter_mut() {
            let mut byte = [255];
            while byte[0] >= 250 {
                getrandom::fill(&mut byte).map_err(|_| EmailError::Unavailable)?;
            }
            *digit = b'0' + byte[0] % 10;
        }
        codes.insert(
            key.clone(),
            Entry {
                code: code.clone(),
                version,
                issued_at: now,
                attempts: 0,
                delivered: false,
                reserved: false,
            },
        );
        Ok(code)
    }

    pub fn verify(
        &self,
        user_id: i64,
        version: i64,
        code: &str,
        now: u64,
    ) -> Result<(), EmailError> {
        self.verify_code(&CodeKey::Totp(user_id), version, code, now)
    }

    pub fn verify_mailbox(&self, recipient: &str, code: &str, now: u64) -> Result<(), EmailError> {
        self.reserve_mailbox(recipient, code, now)?
            .consume(recipient, now)
    }

    pub fn reserve_mailbox(
        &self,
        recipient: &str,
        code: &str,
        now: u64,
    ) -> Result<MailboxProof<'_>, EmailError> {
        let key = mailbox_key(recipient);
        let mut codes = self.codes.lock().map_err(|_| EmailError::Unavailable)?;
        Self::check(&mut codes, &key, 0, code, now)?.reserved = true;
        Ok(MailboxProof {
            cache: self,
            key: Some(key),
        })
    }

    fn verify_code(
        &self,
        key: &CodeKey,
        version: i64,
        code: &str,
        now: u64,
    ) -> Result<(), EmailError> {
        let mut codes = self.codes.lock().map_err(|_| EmailError::Unavailable)?;
        Self::check(&mut codes, key, version, code, now)?;
        codes.remove(key);
        Ok(())
    }

    fn check<'a>(
        codes: &'a mut HashMap<CodeKey, Entry>,
        key: &CodeKey,
        version: i64,
        code: &str,
        now: u64,
    ) -> Result<&'a mut Entry, EmailError> {
        let entry = codes
            .get_mut(key)
            .filter(|entry| {
                entry.delivered
                    && !entry.reserved
                    && entry.version == version
                    && now.saturating_sub(entry.issued_at) < CODE_TTL
            })
            .ok_or(EmailError::InvalidCode)?;
        if entry.attempts >= MAX_ATTEMPTS {
            return Err(EmailError::TooManyAttempts);
        }
        // The lock serializes the attempt check and comparison. An accepted
        // proof can be rolled back without granting extra *wrong* attempts.
        if bool::from(entry.code.as_slice().ct_eq(code.as_bytes())) {
            return Ok(entry);
        }
        entry.attempts += 1;
        if entry.attempts == MAX_ATTEMPTS {
            return Err(EmailError::TooManyAttempts);
        }
        Err(EmailError::InvalidCode)
    }
}

pub(super) fn email_error(error: EmailError) -> axum::response::Response {
    use axum::http::StatusCode;
    let (status, reason, message) = match error {
        EmailError::Unconfigured => (
            StatusCode::SERVICE_UNAVAILABLE,
            "EMAIL_NOT_CONFIGURED",
            "email service not configured",
        ),
        EmailError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "EMAIL_SEND_UNAVAILABLE",
            "email verification service temporarily unavailable",
        ),
        EmailError::Cooldown => (
            StatusCode::TOO_MANY_REQUESTS,
            "VERIFY_CODE_TOO_FREQUENT",
            "please wait before requesting a new code",
        ),
        EmailError::InvalidCode => (
            StatusCode::BAD_REQUEST,
            "INVALID_VERIFY_CODE",
            "invalid or expired verification code",
        ),
        EmailError::TooManyAttempts => (
            StatusCode::TOO_MANY_REQUESTS,
            "VERIFY_CODE_MAX_ATTEMPTS",
            "too many failed attempts, please request a new code",
        ),
    };
    crate::auth_http::failure(status, reason, message)
}

pub(super) const SMTP_KEYS: &[&str] = &[
    "smtp_host",
    "smtp_port",
    "smtp_from",
    "smtp_username",
    "smtp_password",
    "smtp_use_tls",
];

pub(super) struct Smtp {
    endpoint: SocketAddr,
    from: String,
}

impl Smtp {
    pub fn from_settings(
        values: &sub2api_store::settings::SettingsValues,
    ) -> Result<Self, EmailError> {
        let Some(host) = values
            .get("smtp_host")
            .map(str::trim)
            .filter(|host| !host.is_empty())
        else {
            return Err(EmailError::Unconfigured);
        };
        let ip: IpAddr = host.parse().map_err(|_| EmailError::Unconfigured)?;
        let port = values
            .get("smtp_port")
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(587);
        let from = values.get("smtp_from").unwrap_or_default().trim();
        if !ip.is_loopback()
            || port == 0
            || !valid_address(from)
            || values.get("smtp_use_tls") == Some("true")
            || ["smtp_username", "smtp_password"].iter().any(|key| {
                values
                    .get(key)
                    .is_some_and(|value| !value.trim().is_empty())
            })
        {
            return Err(EmailError::Unconfigured);
        }
        Ok(Self {
            endpoint: SocketAddr::new(ip, port),
            from: from.to_owned(),
        })
    }

    pub(super) fn for_capture(
        values: &sub2api_store::settings::SettingsValues,
        capture: SocketAddr,
    ) -> Result<Self, EmailError> {
        let smtp = Self::from_settings(values)?;
        if capture.ip() != std::net::Ipv4Addr::LOCALHOST
            || capture.port() < 1024
            || smtp.endpoint != capture
            || smtp.from != "sender@example.invalid"
            || values.get("smtp_use_tls") != Some("false")
        {
            return Err(EmailError::Unconfigured);
        }
        Ok(smtp)
    }

    async fn deliver(&self, to: &str, code: &[u8; 6]) -> Result<(), EmailError> {
        let code = std::str::from_utf8(code).map_err(|_| EmailError::Unavailable)?;
        let message = Zeroizing::new(format!(
            "From: <{}>\r\nTo: <{to}>\r\nSubject: [Sub2API] Email Verification Code\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nYour verification code is:\r\n{code}\r\nIt expires in 15 minutes.\r\n.\r\n",
            self.from
        ));
        self.send_message(to, &message).await
    }

    /// Only the test-owned, numeric-loopback capture can accept reset links.
    pub(super) async fn deliver_reset(&self, to: &str, link: &str) -> Result<(), EmailError> {
        if self.endpoint.ip() != std::net::Ipv4Addr::LOCALHOST
            || self.endpoint.port() < 1024
            || self.from != "sender@example.invalid"
            || !valid_address(to)
            || !to.to_ascii_lowercase().ends_with("@example.invalid")
            || link.len() > 960
            || !link.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(EmailError::Unconfigured);
        }
        {
            let url = reqwest::Url::parse(link).map_err(|_| EmailError::Unconfigured)?;
            if url.scheme() != "http"
                || url.host_str() != Some("127.0.0.1")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.path() != "/reset-password"
                || url.query().is_none()
                || url.fragment().is_some()
            {
                return Err(EmailError::Unconfigured);
            }
        }
        let message = Zeroizing::new(format!(
            "From: <{}>\r\nTo: <{to}>\r\nSubject: [Sub2API] Password Reset\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n{link}\r\n.\r\n",
            self.from
        ));
        tokio::time::timeout(SMTP_TIMEOUT, self.send_message(to, &message))
            .await
            .map_err(|_| EmailError::Unavailable)?
    }

    async fn send_message(&self, to: &str, message: &str) -> Result<(), EmailError> {
        let stream = TcpStream::connect(self.endpoint)
            .await
            .map_err(|_| EmailError::Unavailable)?;
        let mut io = BufReader::new(stream);
        reply(&mut io, &[220]).await?;
        command(&mut io, "EHLO localhost\r\n", &[250]).await?;
        command(&mut io, &format!("MAIL FROM:<{}>\r\n", self.from), &[250]).await?;
        command(&mut io, &format!("RCPT TO:<{to}>\r\n"), &[250, 251]).await?;
        command(&mut io, "DATA\r\n", &[354]).await?;
        command(&mut io, message, &[250]).await?;
        // The SMTP server has accepted the message. Closing this connection is sufficient.
        Ok(())
    }
}

pub(super) fn valid_address(value: &str) -> bool {
    value.len() <= 254
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"<>(),;:\\\"[]".contains(&byte))
}

async fn command(
    io: &mut BufReader<TcpStream>,
    command: &str,
    expected: &[u16],
) -> Result<(), EmailError> {
    io.get_mut()
        .write_all(command.as_bytes())
        .await
        .map_err(|_| EmailError::Unavailable)?;
    reply(io, expected).await
}

async fn reply(io: &mut BufReader<TcpStream>, expected: &[u16]) -> Result<(), EmailError> {
    let mut line = [0; 512];
    let mut code = None;
    for _ in 0..16 {
        let mut length = 0;
        for slot in &mut line {
            *slot = io.read_u8().await.map_err(|_| EmailError::Unavailable)?;
            length += 1;
            if *slot == b'\n' {
                break;
            }
        }
        let line = &line[..length];
        if line.len() < 5 || !line.ends_with(b"\r\n") || !line[..3].iter().all(u8::is_ascii_digit) {
            return Err(EmailError::Unavailable);
        }
        let status = line[..3]
            .iter()
            .fold(0u16, |value, byte| value * 10 + u16::from(byte - b'0'));
        if !expected.contains(&status) || code.is_some_and(|code| code != status) {
            return Err(EmailError::Unavailable);
        }
        match line[3] {
            b'-' => code = Some(status),
            b' ' | b'\r' => return Ok(()),
            _ => return Err(EmailError::Unavailable),
        }
    }
    Err(EmailError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_code_binds_to_credentials_expires_and_has_a_single_consumer() {
        let verification = EmailVerification::default();
        let code = verification.issue(&CodeKey::Totp(1), 2, 100).unwrap();
        let code = std::str::from_utf8(&*code).unwrap();
        assert_eq!(
            verification.verify(1, 2, code, 100),
            Err(EmailError::InvalidCode)
        );
        verification
            .codes
            .lock()
            .unwrap()
            .get_mut(&CodeKey::Totp(1))
            .unwrap()
            .delivered = true;
        assert_eq!(
            verification.verify(2, 2, code, 101),
            Err(EmailError::InvalidCode)
        );
        assert_eq!(
            verification.verify(1, 3, code, 101),
            Err(EmailError::InvalidCode)
        );
        assert_eq!(
            verification.verify(1, 2, code, 100 + CODE_TTL),
            Err(EmailError::InvalidCode)
        );
        assert!(verification.verify(1, 2, code, 100 + CODE_TTL - 1).is_ok());
        assert_eq!(
            verification.verify(1, 2, code, 100 + CODE_TTL - 1),
            Err(EmailError::InvalidCode)
        );
    }

    #[test]
    fn email_code_attempt_and_resend_limits_allow_a_replacement_after_cooldown() {
        let verification = EmailVerification::default();
        let code = verification.issue(&CodeKey::Totp(1), 2, 100).unwrap();
        verification
            .codes
            .lock()
            .unwrap()
            .get_mut(&CodeKey::Totp(1))
            .unwrap()
            .delivered = true;
        assert_eq!(
            verification
                .issue(&CodeKey::Totp(1), 2, 100 + COOLDOWN - 1)
                .err(),
            Some(EmailError::Cooldown)
        );
        for _ in 1..MAX_ATTEMPTS {
            assert_eq!(
                verification.verify(1, 2, "wrong!", 101),
                Err(EmailError::InvalidCode)
            );
        }
        assert_eq!(
            verification.verify(1, 2, "wrong!", 101),
            Err(EmailError::TooManyAttempts)
        );
        assert_eq!(
            verification.verify(1, 2, std::str::from_utf8(&*code).unwrap(), 102),
            Err(EmailError::TooManyAttempts)
        );
        let replacement = verification
            .issue(&CodeKey::Totp(1), 2, 100 + COOLDOWN)
            .unwrap();
        verification
            .codes
            .lock()
            .unwrap()
            .get_mut(&CodeKey::Totp(1))
            .unwrap()
            .delivered = true;
        assert!(
            verification
                .verify(
                    1,
                    2,
                    std::str::from_utf8(&*replacement).unwrap(),
                    100 + COOLDOWN
                )
                .is_ok()
        );
    }
}

#[cfg(test)]
#[path = "mailbox_proof_tests.rs"]
mod mailbox_tests;

#[cfg(test)]
impl EmailVerification {
    pub(crate) fn expire_held_fixture(&self, email: &str) {
        let mut codes = self.codes.lock().unwrap();
        let entry = codes.get_mut(&mailbox_key(email)).unwrap();
        assert!(entry.reserved);
        entry.issued_at -= CODE_TTL;
    }
    pub(crate) fn delivered_fixture(&self, email: &str, now: u64) -> Zeroizing<String> {
        let key = mailbox_key(email);
        let code = self.issue(&key, 0, now).unwrap();
        self.codes.lock().unwrap().get_mut(&key).unwrap().delivered = true;
        Zeroizing::new(std::str::from_utf8(&*code).unwrap().to_owned())
    }
}
