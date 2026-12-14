//! Notification proof is local to one router. Never share registration or TOTP codes.
use super::*;
use crate::{
    auth_http::{body, clock, failure, success},
    email_verification::{
        COOLDOWN, EmailError, EmailVerification, SMTP_KEYS, Smtp, email_error, valid_address,
    },
};
use axum::{
    Extension, Router,
    routing::{delete, get, post, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::hmac;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};
use sub2api_store::{
    self_notice::{NoticeEdit, NoticeError},
    settings::{SettingsLimits, SettingsRepository},
};

pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    let notice = Router::new()
        .route("/api/v1/user/notify-email/send-code", post(send))
        .route("/api/v1/user/notify-email/verify", post(verify))
        .route("/api/v1/user/notify-email/toggle", put(toggle))
        .route("/api/v1/user/notify-email", delete(remove))
        .layer(Extension(Arc::new(Mutex::new(Registry::default()))));
    router
        .merge(notice)
        .route("/api/v1/settings/email-unsubscribe", get(unsubscribe))
}

const CAPACITY: usize = 1024;
const CODE_TTL: u64 = 900;
const RATE_WINDOW: u64 = 600;
const USER_LIMIT: usize = 5;

struct Delivered {
    owner: i64,
    issued: u64,
    proof: EmailVerification,
}

#[derive(Default)]
struct Registry {
    codes: HashMap<String, Delivered>,
    // As in Go IncrNotifyCodeUserRate, each successful send renews the TTL.
    users: HashMap<i64, (u64, usize)>,
    pending: HashMap<String, i64>,
}
type Codes = Arc<Mutex<Registry>>;

// Reserve both budgets before I/O. A cancelled or failed send must neither
// replace an old proof nor count toward cooldown or the user send limit.
struct Reservation<'a> {
    codes: &'a Codes,
    key: String,
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.codes.lock() {
            registry.pending.remove(&self.key);
        }
    }
}

impl<'a> Reservation<'a> {
    fn new(codes: &'a Codes, owner: i64, email: &str, now: u64) -> Result<Self, Response> {
        let key = email.to_ascii_lowercase();
        let mut registry = codes.lock().map_err(|_| unavailable())?;
        registry
            .codes
            .retain(|_, code| now.saturating_sub(code.issued) < CODE_TTL);
        registry
            .users
            .retain(|_, (last, _)| now.saturating_sub(*last) < RATE_WINDOW);
        if registry.pending.contains_key(&key)
            || registry
                .codes
                .get(&key)
                .is_some_and(|code| now.saturating_sub(code.issued) < COOLDOWN)
        {
            return Err(email_error(EmailError::Cooldown));
        }
        let pending = registry.pending.values().filter(|&&id| id == owner).count();
        if pending + registry.users.get(&owner).map_or(0, |v| v.1) >= USER_LIMIT {
            return Err(failure(
                StatusCode::TOO_MANY_REQUESTS,
                "NOTIFY_CODE_USER_RATE_LIMIT",
                "too many verification codes requested, please try again later",
            ));
        }
        if registry.pending.len() >= 2
            || registry.codes.len() + registry.pending.len() >= CAPACITY
            || registry.users.len() + registry.pending.len() >= CAPACITY
        {
            return Err(unavailable());
        }
        registry.pending.insert(key.clone(), owner);
        Ok(Self { codes, key })
    }

    fn delivered(self, owner: i64, issued: u64, proof: EmailVerification) -> Result<(), Response> {
        let mut registry = self.codes.lock().map_err(|_| unavailable())?;
        registry.codes.insert(
            self.key.clone(),
            Delivered {
                owner,
                issued,
                proof,
            },
        );
        let rate = registry.users.entry(owner).or_default();
        rate.0 = issued;
        rate.1 += 1;
        Ok(())
    }
}

fn consume(codes: &Codes, owner: i64, email: &str, code: &str) -> Result<(), Response> {
    let key = email.to_ascii_lowercase();
    let mut registry = codes.lock().map_err(|_| unavailable())?;
    let entry = registry
        .codes
        .get(&key)
        .filter(|entry| entry.owner == owner)
        .ok_or_else(|| email_error(EmailError::InvalidCode))?;
    entry
        .proof
        .verify_mailbox(email, code, clock()?)
        .map_err(email_error)?;
    registry.codes.remove(&key);
    Ok(())
}

fn unavailable() -> Response {
    handler_error(
        StatusCode::SERVICE_UNAVAILABLE,
        503,
        "Notification email service unavailable",
    )
}
fn bad(message: &'static str) -> Response {
    handler_error(StatusCode::BAD_REQUEST, 400, message)
}
fn settings(panel: &Panel) -> Result<SettingsRepository<'_>, Response> {
    panel
        .store
        .settings(SettingsLimits {
            value_bytes: 4096,
            output_bytes: 32 * 1024,
            ..Default::default()
        })
        .map_err(|_| unavailable())
}

async fn deliver(
    capture: SocketAddr,
    panel: &Panel,
    codes: &Codes,
    owner: i64,
    email: &str,
) -> Result<(), Response> {
    let slot = Reservation::new(codes, owner, email, clock()?)?;
    let values = settings(panel)?
        .get_many(SMTP_KEYS)
        .await
        .map_err(|_| unavailable())?;
    // Only the test capture contract, not an arbitrary relay, including on loopback.
    if !email.to_ascii_lowercase().ends_with("@example.invalid") {
        return Err(email_error(EmailError::Unconfigured));
    }
    let smtp = Smtp::for_capture(&values, capture).map_err(email_error)?;
    // A new bounded proof per slot lets us publish only on SMTP acceptance.
    let proof = EmailVerification::default();
    let now = clock()?;
    proof
        .send_mailbox(smtp, email, now)
        .await
        .map_err(email_error)?;
    slot.delivered(owner, now, proof)
}

#[derive(serde::Deserialize)]
struct Input {
    email: String,
    code: Option<String>,
    disabled: Option<bool>,
}

fn valid_recipient(email: &str) -> bool {
    valid_address(email)
        && email.split_once('@').is_some_and(|(local, domain)| {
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
}

async fn input(state: &AppState, request: Request) -> Result<(Authenticated, Input), Response> {
    let auth = authenticate_global_request(state, &request).await?;
    let input: Input = body(request).await?;
    if !valid_recipient(&input.email) {
        return Err(bad("Invalid request: a valid email is required"));
    }
    Ok((auth, input))
}

async fn send(
    State(state): State<Arc<AppState>>,
    Extension(codes): Extension<Codes>,
    request: Request,
) -> Result<Response, Response> {
    let (auth, input) = input(&state, request).await?;
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    let capture = state
        .config
        .panel
        .as_ref()
        .and_then(|p| p.local_mail_capture)
        .ok_or_else(|| email_error(EmailError::Unconfigured))?;
    deliver(capture, panel, &codes, auth.user.id, &input.email).await?;
    Ok(success(
        json!({"message":"Verification code sent successfully"}),
    ))
}
async fn verify(
    State(state): State<Arc<AppState>>,
    Extension(codes): Extension<Codes>,
    request: Request,
) -> Result<Response, Response> {
    let (auth, input) = input(&state, request).await?;
    let code = input
        .code
        .as_deref()
        .filter(|s| s.chars().count() == 6)
        .ok_or_else(|| bad("Invalid request: a six-character code is required"))?;
    consume(&codes, auth.user.id, &input.email, code)?;
    update(&state, auth, &input.email, NoticeEdit::Verify).await
}
async fn toggle(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, Response> {
    let (auth, input) = input(&state, request).await?;
    update(
        &state,
        auth,
        &input.email,
        NoticeEdit::Toggle(input.disabled.unwrap_or_default()),
    )
    .await
}
async fn remove(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, Response> {
    let (auth, input) = input(&state, request).await?;
    update(&state, auth, &input.email, NoticeEdit::Remove).await
}
async fn update(
    state: &AppState,
    auth: Authenticated,
    email: &str,
    edit: NoticeEdit,
) -> Result<Response, Response> {
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    let _slot = panel
        .profile_writes
        .try_acquire()
        .map_err(|_| unavailable())?;
    panel
        .store
        .edit_notice_email(&auth.user, email, edit)
        .await
        .map_err(|err| match err {
            NoticeError::NotFound => failure(
                StatusCode::BAD_REQUEST,
                "EMAIL_NOT_FOUND",
                "notification email not found",
            ),
            NoticeError::TooMany => failure(
                StatusCode::BAD_REQUEST,
                "TOO_MANY_NOTIFY_EMAILS",
                "maximum 3 notification emails allowed",
            ),
            NoticeError::OwnerChanged => error(
                StatusCode::UNAUTHORIZED,
                "TOKEN_REVOKED",
                "Token has been revoked",
            ),
            _ => unavailable(),
        })?;
    let user = panel
        .store
        .identity_by_id(auth.user.id)
        .await
        .map_err(|_| unavailable())?;
    let extras = panel
        .store
        .profile_extras_by_id(user.id)
        .await
        .map_err(|_| unavailable())?;
    Ok(profile_response(&user, &extras, &auth.settings, None))
}

#[derive(serde::Deserialize)]
struct Claims {
    #[serde(default)]
    email: String,
    #[serde(default)]
    event: String,
    #[serde(default)]
    exp: i64,
}
const SECRET_KEY: &str = "notification_email_unsubscribe_secret";

async fn claims(repo: &SettingsRepository<'_>, token: &str) -> Result<Claims, Response> {
    let (payload, signature) = token
        .split_once('.')
        .filter(|(p, s)| !p.is_empty() && !s.is_empty() && !s.contains('.'))
        .ok_or_else(|| bad("invalid unsubscribe token"))?;
    let invalid = || bad("invalid unsubscribe token signature");
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| invalid())?;
    // An untrusted request must not create or replace a missing signing key.
    let values = repo
        .get_many(&[SECRET_KEY])
        .await
        .map_err(|_| unavailable())?;
    let secret = values
        .get(SECRET_KEY)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, payload.as_bytes(), &signature).map_err(|_| invalid())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| bad("invalid unsubscribe token payload"))?;
    let mut claims: Claims =
        serde_json::from_slice(&bytes).map_err(|_| bad("invalid unsubscribe token payload"))?;
    if claims.email.trim().is_empty() || claims.event.trim().is_empty() {
        return Err(bad("invalid unsubscribe token claims"));
    }
    if claims.exp <= clock()? as i64 {
        return Err(bad("unsubscribe token expired"));
    }
    let event = claims.event.trim().to_ascii_lowercase();
    match event.as_str() {
        "balance.low" | "subscription.expiry_reminder" => {}
        _ => {
            let message = match event.as_str() {
                "auth.verify_code"
                | "auth.password_reset"
                | "notification_email.verify_code"
                | "subscription.purchase_success"
                | "balance.recharge_success"
                | "account.quota_alert"
                | "content_moderation.violation_notice"
                | "content_moderation.account_disabled"
                | "content_moderation.cyber_policy_notice"
                | "ops.alert"
                | "ops.scheduled_report" => {
                    format!("{event} is transactional and cannot be unsubscribed")
                }
                _ => format!("unsupported email template event: {}", claims.event),
            };
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"code":400,"message":message})),
            )
                .into_response());
        }
    }
    claims.event = event;
    Ok(claims)
}

async fn unsubscribe(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Response, Response> {
    if let Some(ConnectInfo(peer)) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .copied()
    {
        let panel = state.panel.as_ref().ok_or_else(unavailable)?;
        let limits = panel
            .store
            .settings(SettingsLimits::default())
            .map_err(|_| unavailable())?
            .get_many(&["panel_rate_limit_settings"])
            .await
            .map_err(|_| unavailable())?;
        panel.check_public_ip(peer.ip(), limits.get("panel_rate_limit_settings"))?;
    }
    let query = request.uri().query().unwrap_or_default();
    if query.len() > 4096 {
        return Err(bad("invalid unsubscribe token"));
    }
    let token = form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "token")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    if token.trim().is_empty() {
        return Err(bad("token is required"));
    }
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    let repo = settings(panel)?;
    let Claims { email, event, .. } = claims(&repo, token.trim()).await?;
    let digest = Sha256::digest(format!("{event}\0{}", email.trim().to_lowercase()));
    repo.set(
        &format!("notification_email_preference:v2:{digest:x}"),
        "unsubscribed",
    )
    .await
    .map_err(|_| unavailable())?;
    let email = email
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;");
    // Event is always one of the two canonical names accepted above.
    Ok(axum::response::Html(format!(r#"<!doctype html><html><head><meta charset="utf-8"><title>Unsubscribed</title></head><body style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;padding:32px;"><h1>Unsubscribed</h1><p>You have unsubscribed <strong>{email}</strong> from <strong>{event}</strong> emails.</p></body></html>"#)).into_response())
}
