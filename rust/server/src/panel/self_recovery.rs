//! Public password recovery: isolated in-memory proofs, synthetic mailboxes only.
use super::*;
use crate::{
    auth_http::{body, clock, failure, fixture_address, success},
    email_verification::{SMTP_KEYS, Smtp, valid_address},
};
use axum::{Extension, Router, routing::post};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    sync::Mutex,
    time::{Duration, Instant},
};
use sub2api_auth::password::MAX_GENERATION_BYTES;
use sub2api_store::settings::{SettingsLimits, SettingsValues};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TOKEN_LIFETIME: Duration = Duration::from_secs(30 * 60);
const SEND_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_MAILBOXES: usize = 1024;
const MAX_WORKERS: usize = 2;
const CAPTCHA: [&str; 3] = [
    "turnstile_enabled",
    "tencent_captcha_enabled",
    "aliyun_captcha_enabled",
];

pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    router.merge(
        Router::new()
            .route("/api/v1/auth/forgot-password", post(forgot))
            .route("/api/v1/auth/reset-password", post(reset))
            .layer(Extension(Arc::new(Mutex::new(Recovery::default())))),
    )
}

struct Proof {
    digest: [u8; 32],
    owner: i64,
    credential: [u8; 32],
}
struct Mailbox {
    sent: Instant,
    // Consuming the proof must not remove the independent cooldown.
    proof: Option<Proof>,
}
#[derive(Default)]
struct Recovery {
    mailboxes: HashMap<String, Mailbox>,
    pending: HashSet<String>,
}
type Cache = Arc<Mutex<Recovery>>;

// Admission precedes account lookup. Drop rolls back only the in-flight
// reservation; a failed resend must not invalidate a previous working link.
struct Delivery {
    cache: Cache,
    email: String,
}
impl Delivery {
    fn reserve(cache: Cache, email: String) -> Option<Self> {
        let mut map = cache.lock().ok()?;
        map.mailboxes
            .retain(|_, entry| entry.sent.elapsed() < TOKEN_LIFETIME);
        if map.pending.len() >= MAX_WORKERS
            || map.mailboxes.len() + map.pending.len() >= MAX_MAILBOXES
            || map
                .mailboxes
                .get(&email)
                .is_some_and(|entry| entry.sent.elapsed() < SEND_COOLDOWN)
            || !map.pending.insert(email.clone())
        {
            return None;
        }
        drop(map);
        Some(Self { cache, email })
    }

    // Lookup, random generation and local SMTP all happen off the HTTP response
    // path. Unknown, inactive, ambiguous and non-fixture accounts get no mail.
    async fn send(self, state: Arc<AppState>, smtp: Smtp, base: String) {
        let Some(panel) = state.panel.as_ref() else {
            return;
        };
        let Some(user) = eligible(panel, &self.email).await else {
            return;
        };
        let mut random = Zeroizing::new([0u8; 32]);
        if getrandom::fill(random.as_mut()).is_err() {
            return;
        }
        let mut token = Zeroizing::new(String::with_capacity(64));
        for byte in random.iter() {
            if write!(token, "{byte:02x}").is_err() {
                return;
            }
        }
        let proof = Proof {
            digest: Sha256::digest(token.as_bytes()).into(),
            owner: user.id,
            credential: credential(&user),
        };
        let encoded: String = form_urlencoded::byte_serialize(self.email.as_bytes()).collect();
        let link = Zeroizing::new(format!(
            "{base}/reset-password?email={encoded}&token={}",
            token.as_str()
        ));
        if smtp.deliver_reset(&self.email, link.as_str()).await.is_ok()
            && let Ok(mut map) = self.cache.lock()
        {
            map.mailboxes.insert(
                self.email.clone(),
                Mailbox {
                    sent: Instant::now(),
                    proof: Some(proof),
                },
            );
        }
    }
}
impl Drop for Delivery {
    fn drop(&mut self) {
        if let Ok(mut map) = self.cache.lock() {
            map.pending.remove(&self.email);
        }
    }
}

fn credential(user: &Identity) -> [u8; 32] {
    Sha256::digest(user.password_hash.expose_secret().as_bytes()).into()
}
async fn eligible(panel: &Panel, email: &str) -> Option<Identity> {
    if !fixture_address(email) {
        return None;
    }
    let user = panel.store.identity_by_email(email).await.ok()?;
    (user.status == "active" && user.role == "user" && user.email == email).then_some(user)
}
fn consume(cache: &Cache, email: &str, token: &str) -> Result<Proof, Response> {
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut map = cache.lock().map_err(|_| unavailable())?;
    let entry = map.mailboxes.get_mut(email).ok_or_else(invalid)?;
    if entry.sent.elapsed() >= TOKEN_LIFETIME
        || !entry
            .proof
            .as_ref()
            .is_some_and(|proof| bool::from(proof.digest.ct_eq(&digest)))
    {
        return Err(invalid());
    }
    // Compare and take under one lock. No unconfirmed write can revive a proof.
    entry.proof.take().ok_or_else(invalid)
}

fn invalid() -> Response {
    failure(
        StatusCode::BAD_REQUEST,
        "INVALID_RESET_TOKEN",
        "invalid or expired password reset token",
    )
}
fn unavailable() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "SERVICE_UNAVAILABLE",
        "service temporarily unavailable",
    )
}
fn validate(email: &str) -> Result<String, Response> {
    if !valid_address(email)
        || !email.split_once('@').is_some_and(|(local, domain)| {
            !local.starts_with('.')
                && !local.ends_with('.')
                && !local.contains("..")
                && domain.contains('.')
                && domain.split('.').all(|part| {
                    !part.is_empty()
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        })
    {
        return Err(handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: a valid email is required",
        ));
    }
    Ok(email.to_ascii_lowercase())
}

fn rate(panel: &Panel, request: &Request, name: &str, limit: usize) -> Result<(), Response> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_default();
    if panel.auth_state.allow(name, &peer, limit, clock()?) {
        return Ok(());
    }
    Err((StatusCode::TOO_MANY_REQUESTS,[("retry-after","60")],Json(json!({"error":"rate limit exceeded","message":"Too many requests, please try again later"}))).into_response())
}

async fn settings(panel: &Panel) -> Result<SettingsValues, Response> {
    let mut keys = vec![
        "backend_mode_enabled",
        "email_verify_enabled",
        "password_reset_enabled",
        "frontend_url",
    ];
    keys.extend(CAPTCHA);
    keys.extend_from_slice(SMTP_KEYS);
    let values = panel
        .store
        .settings(SettingsLimits {
            value_bytes: 4096,
            output_bytes: 64 * 1024,
            ..Default::default()
        })
        .map_err(|_| unavailable())?
        .get_many(&keys)
        .await
        .map_err(|_| unavailable())?;
    if values.get("backend_mode_enabled") == Some("true") {
        return Err(handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Backend mode is active. Registration and self-service auth flows are disabled.",
        ));
    }
    if values.get("email_verify_enabled") != Some("true")
        || values.get("password_reset_enabled") != Some("true")
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "PASSWORD_RESET_DISABLED",
            "password reset is not enabled",
        ));
    }
    Ok(values)
}

fn capture(state: &AppState, settings: &SettingsValues) -> Result<Smtp, Response> {
    let addr = state
        .config
        .panel
        .as_ref()
        .and_then(|p| p.local_mail_capture)
        .filter(|addr| addr.ip() == std::net::Ipv4Addr::LOCALHOST && addr.port() >= 1024)
        .ok_or_else(unavailable)?;
    Smtp::for_capture(settings, addr).map_err(|_| unavailable())
}
fn local_base(settings: &SettingsValues) -> Result<String, Response> {
    let raw = settings.get("frontend_url").unwrap_or_default().trim();
    let base = raw.strip_suffix('/').unwrap_or(raw);
    if base == "http://127.0.0.1"
        || base.strip_prefix("http://127.0.0.1:").is_some_and(|port| {
            port.parse::<u16>()
                .is_ok_and(|p| p != 0 && p.to_string() == port)
        })
    {
        return Ok(base.to_owned());
    }
    Err(handler_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        500,
        "Password reset is not configured",
    ))
}

#[derive(Deserialize)]
struct Forgot {
    email: String,
}
async fn forgot(
    State(state): State<Arc<AppState>>,
    Extension(cache): Extension<Cache>,
    request: Request,
) -> Result<Response, Response> {
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    rate(panel, &request, "forgot-password", 5)?;
    let input: Forgot = body(request).await?;
    let email = validate(&input.email)?;
    let values = settings(panel).await?;
    if CAPTCHA.iter().any(|k| values.get(k) == Some("true")) {
        return Err(failure(
            StatusCode::NOT_IMPLEMENTED,
            "CAPTCHA_UNSUPPORTED",
            "captcha verification is unsupported in this build",
        ));
    }
    let base = local_base(&values)?;
    let smtp = capture(&state, &values)?;
    if let Some(delivery) = Delivery::reserve(cache, email) {
        tokio::spawn(delivery.send(state, smtp, base));
    }
    Ok(success(
        json!({"message":"If your email is registered, you will receive a password reset link shortly."}),
    ))
}

#[derive(Deserialize)]
struct Reset {
    email: String,
    token: String,
    new_password: String,
}
async fn reset(
    State(state): State<Arc<AppState>>,
    Extension(cache): Extension<Cache>,
    request: Request,
) -> Result<Response, Response> {
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    rate(panel, &request, "reset-password", 10)?;
    let input: Reset = body(request).await?;
    let token = Zeroizing::new(input.token);
    let password = Zeroizing::new(input.new_password);
    let email = validate(&input.email)?;
    if token.is_empty() || password.chars().count() < 6 || password.len() > MAX_GENERATION_BYTES {
        return Err(handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: token and a valid new password are required",
        ));
    }
    let values = settings(panel).await?;
    capture(&state, &values)?;
    let proof = consume(&cache, &email, &token)?;
    let user = eligible(panel, &email).await.ok_or_else(invalid)?;
    if proof.owner != user.id || !bool::from(proof.credential.ct_eq(&credential(&user))) {
        return Err(invalid());
    }
    let hash = panel
        .passwords
        .hash(password.as_bytes())
        .await
        .map_err(|_| unavailable())?;
    if !panel
        .store
        .reset_fixture_password(&user, hash.expose_hash())
        .await
        .map_err(|_| unavailable())?
    {
        return Err(invalid());
    }
    panel
        .auth_state
        .revoke_user(user.id)
        .map_err(|_| unavailable())?;
    Ok(success(
        json!({"message":"Your password has been reset successfully. You can now log in with your new password."}),
    ))
}
