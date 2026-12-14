//! Discoverable WebAuthn. The client only receives the opaque token, not
//! verification state. Registration is bound to a password-verified identity.
use super::ceremony_codec as codec;
use super::*;
use axum::{Router, http::header::CACHE_CONTROL, routing::post};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex, time::Instant};
use sub2api_auth::password::PasswordError;
use sub2api_store::ceremony::CeremonyError;
use webauthn_rs_core::{
    WebauthnCore,
    proto::{
        AuthenticationState, PublicKeyCredential, RegisterPublicKeyCredential, RegistrationState,
        UserVerificationPolicy,
    },
};
use zeroize::Zeroizing;

const TTL: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 512;
const MAX_BODY: usize = 64 * 1024;
enum Ceremony {
    Register {
        owner: i64,
        version: i64,
        handle: Vec<u8>,
        state: RegistrationState,
    },
    Login(AuthenticationState),
}
struct Entry {
    started: Instant,
    ceremony: Ceremony,
}
#[derive(Default)]
pub(crate) struct Ceremonies {
    entries: Mutex<HashMap<[u8; 32], Entry>>,
}
impl Ceremonies {
    fn insert(&self, ceremony: Ceremony) -> Result<String, Response> {
        let token = crate::refresh::random_hex::<32>().map_err(|_| unavailable())?;
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut entries = self.entries.lock().map_err(|_| unavailable())?;
        entries.retain(|_, entry| entry.started.elapsed() < TTL);
        if entries.len() >= MAX_SESSIONS || entries.contains_key(&key) {
            return Err(unavailable());
        }
        entries.insert(
            key,
            Entry {
                started: Instant::now(),
                ceremony,
            },
        );
        Ok(token)
    }
    fn take(&self, token: &str) -> Result<Ceremony, Response> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        self.entries
            .lock()
            .map_err(|_| unavailable())?
            .remove(&key)
            .filter(|entry| entry.started.elapsed() < TTL)
            .map(|entry| entry.ceremony)
            .ok_or_else(expired)
    }
}
fn expired() -> Response {
    failure(
        StatusCode::BAD_REQUEST,
        "PASSKEY_SESSION_INVALID",
        "passkey session is invalid or expired",
    )
}
fn invalid() -> Response {
    failure(
        StatusCode::UNAUTHORIZED,
        "PASSKEY_VERIFICATION_FAILED",
        "passkey verification failed",
    )
}
fn disabled() -> Response {
    failure(
        StatusCode::FORBIDDEN,
        "PASSKEY_DISABLED",
        "passkey authentication is not enabled",
    )
}
fn store_error(e: CeremonyError) -> Response {
    match e {
        CeremonyError::Disabled => disabled(),
        CeremonyError::BackendMode => failure(
            StatusCode::FORBIDDEN,
            "BACKEND_MODE_ADMIN_ONLY",
            "Backend mode is active. Only admin login is allowed.",
        ),
        CeremonyError::StaleIdentity | CeremonyError::Invalid => invalid(),
        CeremonyError::Exists => failure(
            StatusCode::CONFLICT,
            "PASSKEY_ALREADY_EXISTS",
            "this passkey is already registered",
        ),
        _ => unavailable(),
    }
}
// No Host or forwarded header is a source of RP trust. The library's core
// supports the variable-length opaque handles used by the Go schema.
pub(crate) fn configured(state: &AppState) -> bool {
    relying_party(state).is_some()
}

fn relying_party(state: &AppState) -> Option<(&str, Vec<reqwest::Url>)> {
    let cfg = state.config.panel.as_ref().filter(|c| c.webauthn_enabled)?;
    let id = cfg.webauthn_rp_id.as_str();
    if id.len() > 253
        || (!id.contains('.') && id != "localhost")
        || id.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || !(1..=16).contains(&cfg.webauthn_origins.len())
    {
        return None;
    }
    let mut origins = Vec::new();
    for raw in &cfg.webauthn_origins {
        let url = reqwest::Url::parse(raw).ok()?;
        let host = url.host_str()?;
        if url.origin().ascii_serialization() != *raw
            || !(url.scheme() == "https" || (url.scheme() == "http" && host == "localhost"))
            || !(host == id
                || host
                    .strip_suffix(id)
                    .is_some_and(|prefix| prefix.ends_with('.')))
        {
            return None;
        }
        origins.push(url);
    }
    Some((id, origins))
}

fn verifier(state: &AppState) -> Option<WebauthnCore> {
    let (id, origins) = relying_party(state)?;
    Some(WebauthnCore::new_unsafe_experts_only(
        "Sub2API",
        id,
        origins,
        TTL,
        Some(false),
        Some(false),
    ))
}
#[derive(Clone, Copy)]
enum Action {
    Create,
    Register,
    Get,
    Login,
}
pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    let mut group = Router::new();
    for (path, action) in [
        ("/api/v1/user/passkeys/register/begin", Action::Create),
        ("/api/v1/user/passkeys/register/finish", Action::Register),
        ("/api/v1/auth/passkey/login/begin", Action::Get),
        ("/api/v1/auth/passkey/login/finish", Action::Login),
    ] {
        group = group.route(
            path,
            post(
                move |State(state): State<Arc<AppState>>, req: Request| async move {
                    let mut response = handle(&state, req, action).await.unwrap_or_else(|e| e);
                    response.headers_mut().insert(
                        CACHE_CONTROL,
                        axum::http::HeaderValue::from_static("no-store"),
                    );
                    response
                },
            ),
        );
    }
    router.merge(group)
}
async fn handle(state: &AppState, req: Request, action: Action) -> Result<Response, Response> {
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    let remote = peer(&req);
    let owner = match action {
        Action::Create | Action::Register => {
            Some(crate::panel::authenticated_owner(state, &req).await?)
        }
        Action::Get | Action::Login => {
            let bucket = if matches!(action, Action::Get) {
                "passkey-login-begin"
            } else {
                "passkey-login-finish"
            };
            rate(&panel.auth_state, bucket, &remote, 20, clock()?)?;
            None
        }
    };
    let core = verifier(state).ok_or_else(disabled)?;
    let repo = panel
        .store
        .settings(SettingsLimits::default())
        .map_err(|_| unavailable())?;
    let flags = repo
        .get_many(&["passkey_enabled"])
        .await
        .map_err(|_| unavailable())?;
    if flags.iter().any(|(_, v)| v != "true") {
        return Err(disabled());
    }
    match (action, owner) {
        (Action::Create, Some(user)) => register_options(panel, &core, user, req).await,
        (Action::Register, Some(user)) => register(panel, core, user, finish(req).await?).await,
        (Action::Get, None) => {
            let flags = settings(panel).await?;
            let tencent = enabled(&flags, "tencent_captcha_enabled");
            let aliyun = enabled(&flags, "aliyun_captcha_enabled");
            // Go's action CAPTCHA applies to Tencent and Aliyun only.
            if tencent || aliyun {
                if tencent && aliyun || enabled(&flags, "turnstile_enabled") {
                    return Err(failure(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "CAPTCHA_PROVIDER_CONFLICT",
                        "multiple captcha providers are enabled",
                    ));
                }
                return Err(failure(
                    StatusCode::NOT_IMPLEMENTED,
                    "CAPTCHA_UNSUPPORTED",
                    "captcha verification is unsupported in this build",
                ));
            }
            let builder = core
                .new_challenge_authenticate_builder(vec![], Some(UserVerificationPolicy::Required))
                .map_err(|_| unavailable())?;
            let (options, session) = core
                .generate_challenge_authenticate(builder)
                .map_err(|_| unavailable())?;
            let token = panel.ceremonies.insert(Ceremony::Login(session))?;
            Ok(success(json!({"session_token":token,"options":options})))
        }
        (Action::Login, None) => {
            let fingerprint = binding(&remote, req.headers());
            login_with_key(panel, core, finish(req).await?, &fingerprint).await
        }
        _ => Err(unavailable()),
    }
}
#[derive(Deserialize)]
struct Password {
    password: String,
}
#[derive(Deserialize)]
struct Finish {
    session_token: String,
    #[serde(default)]
    name: String,
    credential: Value,
}
async fn finish(req: Request) -> Result<Finish, Response> {
    let malformed = || bad_request("Invalid passkey response");
    let raw = to_bytes(req.into_body(), MAX_BODY)
        .await
        .map_err(|_| malformed())?;
    let input: Finish = serde_json::from_slice(&raw).map_err(|_| malformed())?;
    if input.session_token.is_empty() || !input.credential.is_object() {
        return Err(malformed());
    }
    Ok(input)
}
fn version(user: &Identity) -> i64 {
    derived_token_version(&user.email, user.password_hash.expose_secret(), 0)
}
async fn register_options(
    panel: &Panel,
    core: &WebauthnCore,
    user: Identity,
    req: Request,
) -> Result<Response, Response> {
    let password = match body::<Password>(req).await {
        Ok(value) if !value.password.is_empty() => Zeroizing::new(value.password),
        Err(res) if res.status() == StatusCode::PAYLOAD_TOO_LARGE => return Err(res),
        _ => {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                "PASSWORD_REQUIRED",
                "password is required",
            ));
        }
    };
    match panel
        .passwords
        .verify(password.as_bytes(), user.password_hash.expose_secret())
        .await
    {
        Ok(true) => (),
        Ok(false) | Err(PasswordError::MalformedHash | PasswordError::InputTooLong) => {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                "PASSWORD_INCORRECT",
                "current password is incorrect",
            ));
        }
        Err(_) => return Err(unavailable()),
    }
    drop(password);
    let mut candidate = [0; 32];
    getrandom::fill(&mut candidate).map_err(|_| unavailable())?;
    let data = panel
        .store
        .begin_passkey_registration(&user, &candidate)
        .await
        .map_err(store_error)?;
    let display = if user.username.trim().is_empty() {
        &user.email
    } else {
        user.username.trim()
    };
    let builder = core
        .new_challenge_register_builder(&data.user_handle, &user.email, display)
        .map_err(|_| unavailable())?
        .user_verification_policy(UserVerificationPolicy::Required)
        .require_resident_key(true)
        .exclude_credentials(Some(
            data.exclusions
                .iter()
                .map(|c| c.credential_id.clone())
                .collect(),
        ));
    let (options, state) = core
        .generate_challenge_register(builder)
        .map_err(|_| unavailable())?;
    let mut options = serde_json::to_value(options).map_err(|_| unavailable())?;
    options["publicKey"]["extensions"] = json!({"credProps":true});
    if let Some(list) = options["publicKey"]["excludeCredentials"].as_array_mut() {
        for (descriptor, record) in list.iter_mut().zip(data.exclusions) {
            if !record.transports.is_empty() {
                descriptor["transports"] = json!(record.transports);
            }
        }
    }
    let token = panel.ceremonies.insert(Ceremony::Register {
        owner: user.id,
        version: version(&user),
        handle: data.user_handle,
        state,
    })?;
    Ok(success(json!({"session_token":token,"options":options})))
}

// Bound CPU work independently of request admission; cancellation must not
// release the permit while the verification thread is still running.
async fn verify<T: Send + 'static>(
    work: impl FnOnce() -> Option<T> + Send + 'static,
) -> Result<T, Response> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let permit = SLOTS.try_acquire().map_err(|_| unavailable())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| unavailable())?
    .ok_or_else(invalid)
}
fn credential_id(raw: &Value) -> Option<Vec<u8>> {
    if raw["type"] != "public-key" || raw["id"] != raw["rawId"] {
        return None;
    }
    let id = B64.decode(raw["rawId"].as_str()?).ok()?;
    (1..=1023).contains(&id.len()).then_some(id)
}
async fn register(
    panel: &Panel,
    core: WebauthnCore,
    user: Identity,
    input: Finish,
) -> Result<Response, Response> {
    let Ceremony::Register {
        owner,
        version: expected,
        handle,
        state,
    } = panel.ceremonies.take(&input.session_token)?
    else {
        return Err(expired());
    };
    if user.id != owner || expected != version(&user) {
        return Err(expired());
    }
    let raw = input.credential;
    let (id, record) = verify(move || {
        let id = credential_id(&raw)?;
        if raw["clientExtensionResults"]["credProps"]["rk"] == false {
            return None;
        }
        let reg: RegisterPublicKeyCredential = serde_json::from_value(raw.clone()).ok()?;
        let cred = core.register_credential(&reg, &state, None).ok()?;
        if !cred.user_verified || cred.cred_id != id {
            return None;
        }
        Some((id, codec::encode(&cred, &raw)?))
    })
    .await?;
    let mut name = input.name.trim().chars().take(100).collect::<String>();
    if name.is_empty() {
        name = "Passkey".to_owned()
    }
    let row = panel
        .store
        .finish_passkey_registration(&user, &handle, &id, &name, &record)
        .await
        .map_err(store_error)?;
    Ok(success(
        json!({"id":row.id,"name":row.name,"created_at":row.created_at,"backup":row.backup}),
    ))
}
async fn login_with_key(
    panel: &Panel,
    core: WebauthnCore,
    input: Finish,
    fingerprint: &str,
) -> Result<Response, Response> {
    let Ceremony::Login(mut session) = panel.ceremonies.take(&input.session_token)? else {
        return Err(expired());
    };
    let id = credential_id(&input.credential).ok_or_else(invalid)?;
    let assertion: PublicKeyCredential =
        serde_json::from_value(input.credential).map_err(|_| invalid())?;
    let handle = assertion
        .response
        .user_handle
        .as_deref()
        .filter(|v| (16..=64).contains(&v.len()))
        .ok_or_else(invalid)?;
    let snapshot = panel
        .store
        .passkey_login_credential(&id, handle)
        .await
        .map_err(store_error)?;
    let data = snapshot.credential_data.clone();
    let updated = verify(move || {
        let stored = codec::decode(&data)?;
        if stored.cred_id != id || assertion.raw_id != id {
            return None;
        }
        session.set_allowed_credentials(vec![stored]);
        let result = core.authenticate_credential(&assertion, &session).ok()?;
        if !result.user_verified() || result.cred_id() != &id {
            return None;
        }
        codec::update(&data, &result)
    })
    .await?;
    let flags = settings(panel).await?;
    gates(&snapshot.user, &flags)?;
    let bound = if enabled(&flags, "session_binding_enabled") {
        fingerprint
    } else {
        ""
    };
    // Like Go, a UV assertion is a verified second factor. Keep refresh
    // private until the persistent credential compare-and-update commits.
    let (hold, mut pair) =
        reserve_verified_pair(panel, &snapshot.user, bound, true).ok_or_else(unavailable)?;
    pair["user"] = user_dto(&snapshot.user)?;
    panel
        .store
        .finish_passkey_login(&snapshot, &updated)
        .await
        .map_err(store_error)?;
    hold.publish(clock()?).map_err(|_| unavailable())?;
    Ok(success(pair))
}
