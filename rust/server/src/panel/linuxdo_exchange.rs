//! Explicit local-only LinuxDo token protocol exercise. Never construct an
//! outbound request from database secrets, request headers or a callback URL.
use crate::config::{ConfigError, LinuxDoConnect, MockTokenAuth, oauth_url};
use reqwest::{Client, Url};
#[path = "linuxdo_userinfo.rs"]
mod userinfo;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::{collections::HashMap, sync::Mutex, time::Duration};
use sub2api_store::profile::LinuxDoFixtureReceipt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

// Public fixture markers, not credentials. Non-fixture settings fail closed.
const CLIENT: &str = "sub2api-linuxdo-mock";
const SECRET: &str = "sub2api-linuxdo-mock-secret";
const LIMIT: usize = 64 * 1024;
const DEADLINE: Duration = Duration::from_secs(2);

pub(crate) struct MockExchange {
    client: Client,
    url: Url,
    method: MockTokenAuth,
    userinfo: bool,
    slots: Semaphore,
    receipt_slots: Arc<Semaphore>,
    receipts: Mutex<HashMap<[u8; 32], (LinuxDoFixtureReceipt, OwnedSemaphorePermit)>>,
}
pub(super) enum ExchangeError {
    Busy,
    Failed,
    UserInfo,
}
impl MockExchange {
    pub(crate) fn open(config: &LinuxDoConnect) -> Result<Option<Self>, ConfigError> {
        let Some(method) = config.local_token_mock else {
            return Ok(None);
        };
        // RuntimeConfig already checked that the authorization origin is
        // canonical numeric loopback HTTP with an explicit non-system port.
        let invalid = ConfigError("invalid LinuxDo local mock");
        let Some(mut url) = oauth_url(&config.authorize_url) else {
            return Err(invalid);
        };
        if url.scheme() != "http" || url.port().is_none_or(|p| p < 1024) || url.query().is_some() {
            return Err(invalid);
        }
        url.set_path("/oauth2/token");
        let client = Client::builder()
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_millis(500))
            .timeout(DEADLINE)
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| ConfigError("cannot initialize local LinuxDo mock"))?;
        Ok(Some(Self {
            client,
            url,
            method,
            userinfo: config.local_userinfo_mock,
            slots: Semaphore::new(2),
            receipt_slots: Arc::new(Semaphore::new(64)),
            receipts: Mutex::default(),
        }))
    }
    // Never reconstruct binding authority from the database or public JSON.
    // Keep only hashes and short-lived row receipts on the issuing mock.
    pub(super) fn reserve_receipt(&self) -> Option<OwnedSemaphorePermit> {
        self.receipts.lock().ok()?.retain(|_, (r, _)| r.live());
        self.receipt_slots.clone().try_acquire_owned().ok()
    }
    pub(super) fn remember(
        &self,
        token: &str,
        receipt: LinuxDoFixtureReceipt,
        slot: OwnedSemaphorePermit,
    ) -> Option<()> {
        self.receipts
            .lock()
            .ok()?
            .insert(Sha256::digest(token).into(), (receipt, slot));
        Some(())
    }
    pub(crate) fn receipt(&self, token: &str) -> Option<LinuxDoFixtureReceipt> {
        let key: [u8; 32] = Sha256::digest(token).into();
        self.receipts
            .lock()
            .ok()?
            .get(&key)
            .map(|(r, _)| *r)
            .filter(|r| r.live())
    }
    // A committed choice replaces exactly the issuing receipt, never its
    // capacity permit or deadline. No cache lock is held over a database await.
    pub(crate) fn advance_choice(
        &self,
        token: &str,
        previous: LinuxDoFixtureReceipt,
        next: LinuxDoFixtureReceipt,
    ) -> Option<()> {
        let key: [u8; 32] = Sha256::digest(token).into();
        let mut receipts = self.receipts.lock().ok()?;
        let (current, _) = receipts.get_mut(&key)?;
        if *current != previous || !next.live() {
            return None;
        }
        *current = next;
        Some(())
    }
    pub(crate) fn forget(&self, token: &str) {
        let key: [u8; 32] = Sha256::digest(token).into();
        if let Ok(mut receipts) = self.receipts.lock() {
            receipts.remove(&key);
        }
    }
    pub(super) fn accepts(&self, id: &str, secret: &str, callback: &str) -> bool {
        id == CLIENT
            && (secret == SECRET || (self.method == MockTokenAuth::None && secret.is_empty()))
            && callback_url(callback).is_some()
    }
    pub(super) async fn exchange(
        &self,
        code: &str,
        verifier: Option<&str>,
        callback: &str,
    ) -> Result<Option<userinfo::Claims>, ExchangeError> {
        if !code.starts_with("mock-") || callback_url(callback).is_none() {
            return Err(ExchangeError::Failed);
        }
        let _permit = self.slots.try_acquire().map_err(|_| ExchangeError::Busy)?;
        // Keep one permit and one total time budget across both requests.
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let access = tokio::time::timeout_at(deadline, self.request(code, verifier, callback))
            .await
            .ok()
            .flatten()
            .ok_or(ExchangeError::Failed)?;
        if !self.userinfo {
            return Ok(None);
        }
        tokio::time::timeout_at(deadline, self.profile(&access))
            .await
            .ok()
            .flatten()
            .map(Some)
            .ok_or(ExchangeError::UserInfo)
    }
    async fn profile(&self, access: &str) -> Option<userinfo::Claims> {
        let mut url = self.url.clone();
        url.set_path("/api/user");
        let request = self
            .client
            .get(url)
            .header("accept", "application/json")
            .bearer_auth(access);
        let body = read_body(request).await?;
        userinfo::parse(&body)
    }
    async fn request(
        &self,
        code: &str,
        verifier: Option<&str>,
        callback: &str,
    ) -> Option<Zeroizing<String>> {
        let mut req = self
            .client
            .post(self.url.clone())
            .header("accept", "application/json");
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT),
            ("code", code),
            ("redirect_uri", callback),
        ];
        if let Some(value) = verifier {
            fields.push(("code_verifier", value));
        }
        match self.method {
            MockTokenAuth::ClientSecretPost => fields.push(("client_secret", SECRET)),
            MockTokenAuth::ClientSecretBasic => req = req.basic_auth(CLIENT, Some(SECRET)),
            MockTokenAuth::None => {}
        }
        let body = read_body(req.form(&fields)).await?;
        parse(std::str::from_utf8(&body).ok()?.trim())
    }
}
async fn read_body(req: reqwest::RequestBuilder) -> Option<Zeroizing<Vec<u8>>> {
    let mut response = req.send().await.ok()?;
    if !response.status().is_success()
        || response.content_length().is_some_and(|n| n > LIMIT as u64)
    {
        return None;
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > LIMIT - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}
fn callback_url(raw: &str) -> Option<Url> {
    let url = oauth_url(raw)?;
    (url.scheme() == "http"
        && url.path() == "/api/v1/auth/oauth/linuxdo/callback"
        && url.query().is_none()
        && url.as_str() == raw)
        .then_some(url)
}

#[derive(Deserialize)]
struct Wire {
    access_token: String,
    token_type: Option<String>,
    error: Option<serde::de::IgnoredAny>,
}
fn parse(body: &str) -> Option<Zeroizing<String>> {
    let (token, kind) = if body.starts_with('{') {
        let wire: Wire = serde_json::from_str(body).ok()?;
        if wire.error.is_some() {
            return None;
        }
        (wire.access_token, wire.token_type)
    } else {
        let bytes = body.as_bytes();
        if body.contains(';')
            || bytes.iter().enumerate().any(|(i, b)| {
                *b == b'%'
                    && !bytes
                        .get(i + 1..i + 3)
                        .is_some_and(|p| p.iter().all(u8::is_ascii_hexdigit))
            })
        {
            return None;
        }
        let (mut token, mut kind) = (None, None);
        for (name, value) in form_urlencoded::parse(bytes) {
            match name.as_ref() {
                "access_token" if token.is_none() => token = Some(value.into_owned()),
                "token_type" if kind.is_none() => kind = Some(value.into_owned()),
                "access_token" | "token_type" | "error" => return None,
                _ => {}
            }
        }
        (token?, kind)
    };
    let token = Zeroizing::new(token);
    let kind = kind.as_deref().unwrap_or_default().trim();
    if !kind.is_empty() && !kind.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let trimmed = token.trim();
    let core = trimmed.trim_end_matches('=');
    if trimmed.len() > 8192
        || core.is_empty()
        || !core.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
    {
        return None;
    }
    if trimmed.len() == token.len() {
        Some(token)
    } else {
        Some(Zeroizing::new(trimmed.to_owned()))
    }
}
