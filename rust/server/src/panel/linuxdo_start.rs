//! LinuxDo browser login and binding starts. Build the URL, never follow it or
//! exchange credentials here. The callback is a separate state transition.
use super::{
    AppState, Panel,
    bind_cookie::{self, OAUTH_PATH, scoped},
    handler_error,
};
use crate::{
    auth_http::{failure, linuxdo_start_post, success},
    config::{LinuxDoConnect, oauth_url},
    profile::{local_return_path, query_escape},
};
use axum::{
    extract::{Request, State},
    http::{
        HeaderValue, Method, StatusCode,
        header::{CACHE_CONTROL, LOCATION, REFERRER_POLICY, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac;
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::BTreeMap, sync::Arc};
use sub2api_store::settings::SettingsLimits;

#[path = "linuxdo_callback.rs"]
mod callback;
pub(crate) use callback::callback;

enum Entry<'a> {
    Login(&'a mut Request),
    Bind,
    Callback,
}
const PATH: &str = "/api/v1/auth/oauth/linuxdo";
const KEYS: &[&str] = &[
    "backend_mode_enabled",
    "linuxdo_connect_enabled",
    "linuxdo_connect_client_id",
    "linuxdo_connect_client_secret",
    "linuxdo_connect_redirect_url",
];
struct Client {
    id: String,
    callback: String,
}
async fn client(
    panel: &Panel,
    entry: Entry<'_>,
    mock: Option<&super::linuxdo_exchange::MockExchange>,
) -> Result<Client, Response> {
    let error = || {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "service temporarily unavailable",
        )
    };
    let limits = SettingsLimits {
        value_bytes: 16384,
        output_bytes: 65536,
        ..SettingsLimits::default()
    };
    let repo = panel.store.settings(limits).map_err(|_| error())?;
    let mut keys = KEYS.to_vec();
    if matches!(entry, Entry::Login(_)) {
        keys.extend([
            "turnstile_enabled",
            "tencent_captcha_enabled",
            "aliyun_captcha_enabled",
        ]);
    }
    let values = repo.get_many(&keys).await.map_err(|_| error())?;
    // BackendModeAuthGuard allows callbacks but not self-service starts.
    if !matches!(entry, Entry::Callback) && values.get("backend_mode_enabled") == Some("true") {
        return Err(handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Backend mode is active. Registration and self-service auth flows are disabled.",
        ));
    }
    if let Entry::Login(request) = entry {
        // The Go backend guard runs outside the POST limiter. The settings
        // repository has released its connection before waiting for the body.
        if request.method() == Method::POST {
            linuxdo_start_post(panel, request).await?;
        }
        // Go VerifyActionCaptchaIfEnabled does not extend Turnstile to OAuth.
        let tencent = values.get("tencent_captcha_enabled") == Some("true");
        let aliyun = values.get("aliyun_captcha_enabled") == Some("true");
        if tencent || aliyun {
            if (tencent && aliyun) || values.get("turnstile_enabled") == Some("true") {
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
    }
    if values.get("linuxdo_connect_enabled") != Some("true") {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "OAUTH_DISABLED",
            "oauth login is disabled",
        ));
    }
    let invalid = |msg| {
        failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OAUTH_CONFIG_INVALID",
            msg,
        )
    };
    let id = values
        .get("linuxdo_connect_client_id")
        .unwrap_or_default()
        .trim();
    let callback = values
        .get("linuxdo_connect_redirect_url")
        .unwrap_or_default()
        .trim();
    if id.is_empty() {
        return Err(invalid("oauth client id not configured"));
    }
    if id.len() > 512 || id.chars().any(char::is_control) {
        return Err(invalid("oauth client id invalid"));
    }
    if callback.is_empty() {
        return Err(invalid("oauth redirect url not configured"));
    }
    if oauth_url(callback).is_none() {
        return Err(invalid("oauth redirect url invalid"));
    }
    let secret = values
        .get("linuxdo_connect_client_secret")
        .unwrap_or_default()
        .trim();
    if let Some(mock) = mock {
        if !mock.accepts(id, secret, callback) {
            return Err(invalid("oauth local mock requires synthetic settings"));
        }
    } else if secret.is_empty() {
        return Err(invalid("oauth client secret not configured"));
    }
    Ok(Client {
        id: id.into(),
        callback: callback.into(),
    })
}

fn random() -> Option<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(B64.encode(bytes))
}

fn location(
    config: &LinuxDoConnect,
    client: &Client,
    state: &str,
    verifier: Option<&str>,
) -> Option<HeaderValue> {
    let mut url = oauth_url(&config.authorize_url)?;
    let mut query = BTreeMap::<String, Vec<String>>::new();
    for (k, v) in url.query_pairs() {
        query
            .entry(k.into_owned())
            .or_default()
            .push(v.into_owned());
    }
    let mut set = |k: &str, v: &str| {
        query.insert(k.to_owned(), vec![v.to_owned()]);
    };
    set("response_type", "code");
    set("client_id", &client.id);
    set("redirect_uri", &client.callback);
    set("state", state);
    if !config.scopes.trim().is_empty() {
        set("scope", &config.scopes);
    }
    if let Some(verifier) = verifier {
        set(
            "code_challenge",
            &B64.encode(Sha256::digest(verifier.as_bytes())),
        );
        set("code_challenge_method", "S256");
    }
    let mut encoded = String::new();
    for (key, values) in query {
        let key = query_escape(&key);
        for value in values {
            if !encoded.is_empty() {
                encoded.push('&');
            }
            encoded.push_str(&key);
            encoded.push('=');
            encoded.push_str(&query_escape(&value));
        }
    }
    url.set_query(Some(&encoded));
    if url.as_str().len() > 8192 {
        return None;
    }
    HeaderValue::from_str(url.as_str()).ok()
}

// Parse the first occurrence of each query parameter, just like Gin Query.
// Body fields can never select the flow, return URL or promotion.
#[derive(Default)]
struct StartQuery<'a> {
    redirect: Option<Cow<'a, str>>,
    promo: Option<Cow<'a, str>>,
    bind: Option<bool>,
}

impl<'a> StartQuery<'a> {
    fn parse(query: &'a str) -> Option<Self> {
        if query.len() > 16384 {
            return None;
        }
        let mut params = Self::default();
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "redirect" if params.redirect.is_none() => params.redirect = Some(value),
                "promo_code" if params.promo.is_none() => params.promo = Some(value),
                "intent" if params.bind.is_none() => params.bind = Some(bind_intent(&value)),
                _ => {}
            }
        }
        Some(params)
    }
}

fn bind_intent(value: &str) -> bool {
    let intent = value.trim();
    intent.eq_ignore_ascii_case("bind") || intent.eq_ignore_ascii_case("bind_current_user")
}

fn start(
    config: &LinuxDoConnect,
    client: &Client,
    binding: Option<(i64, &str)>,
    query: Option<StartQuery<'_>>,
    secure: bool,
    post: bool,
) -> Response {
    let too_large = || {
        failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "REQUEST_TOO_LARGE",
            "request too large",
        )
    };
    let Some(query) = query else {
        return too_large();
    };
    let redirect = query
        .redirect
        .as_deref()
        .map(str::trim)
        .filter(|p| local_return_path(p) && !p.contains("://"))
        .unwrap_or("/dashboard");
    let promo = query.promo.as_deref().unwrap_or_default().trim();
    if promo.len() > 2048 {
        return too_large();
    }
    let Some(state) = random() else {
        return failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OAUTH_STATE_GEN_FAILED",
            "failed to generate oauth state",
        );
    };
    let Some(browser) = random() else {
        return failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OAUTH_BROWSER_SESSION_GEN_FAILED",
            "failed to generate oauth browser session",
        );
    };
    let verifier = if config.use_pkce {
        let Some(v) = random() else {
            return failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OAUTH_PKCE_GEN_FAILED",
                "failed to generate pkce verifier",
            );
        };
        Some(v)
    } else {
        None
    };
    let Some(url) = location(config, client, &state, verifier.as_deref()) else {
        return failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OAUTH_BUILD_URL_FAILED",
            "failed to build oauth authorization url",
        );
    };
    let (intent, signed) = if let Some((id, secret)) = binding {
        let payload = id.to_string();
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let signature = B64.encode(hmac::sign(&key, payload.as_bytes()).as_ref());
        ("bind_current_user", format!("{payload}.{signature}"))
    } else {
        // A new login must clear any stale signed target, not bind it.
        ("login", String::new())
    };
    let mut response = if post {
        let Ok(authorize_url) = url.to_str() else {
            return failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OAUTH_BUILD_URL_FAILED",
                "failed to build oauth authorization url",
            );
        };
        success(serde_json::json!({"authorize_url":authorize_url}))
    } else {
        (StatusCode::FOUND, [(LOCATION, url)]).into_response()
    };
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    let mut put = |name, path, value: &str| {
        headers.append(SET_COOKIE, scoped(name, &B64.encode(value), path, secure));
    };
    put("linuxdo_oauth_state", PATH, &state);
    put("linuxdo_oauth_redirect", PATH, redirect);
    put("linuxdo_oauth_intent", PATH, intent);
    put("oauth_promo_code", OAUTH_PATH, promo);
    put("oauth_pending_browser_session", OAUTH_PATH, &browser);
    put("oauth_pending_session", OAUTH_PATH, "");
    put("linuxdo_oauth_bind_user", PATH, &signed);
    if let Some(v) = verifier {
        put("linuxdo_oauth_verifier", PATH, &v);
    }
    response
}

pub(crate) async fn bind(State(state): State<Arc<AppState>>, request: Request) -> Response {
    begin(&state, request, true).await
}

pub(crate) async fn login(State(state): State<Arc<AppState>>, request: Request) -> Response {
    begin(&state, request, false).await
}

async fn begin(state: &AppState, mut request: Request, force_bind: bool) -> Response {
    // Axum routes HEAD through GET unless explicitly guarded. Never rotate
    // browser state on metadata probes.
    let post = !force_bind && request.method() == Method::POST;
    if request.method() != Method::GET && !post {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(
                axum::http::header::ALLOW,
                if force_bind { "GET" } else { "GET, POST" },
            )],
        )
            .into_response();
    }
    let (Some(panel), Some(panel_config)) = (&state.panel, &state.config.panel) else {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "CONFIG_NOT_READY",
            "config not loaded",
        );
    };
    // Only the dedicated /bind/start skips the login captcha gate. The query
    // intent on /start may require a handoff but never bypass these checks.
    let entry = if force_bind {
        Entry::Bind
    } else {
        Entry::Login(&mut request)
    };
    let client = match client(panel, entry, state.linuxdo_mock.as_ref()).await {
        Ok(client) => client,
        Err(e) => return e,
    };
    let secure = bind_cookie::secure(&request);
    let query = StartQuery::parse(request.uri().query().unwrap_or_default());
    let binding = force_bind || query.as_ref().and_then(|q| q.bind).unwrap_or(false);
    if !binding {
        return start(
            &state.config.linuxdo_connect,
            &client,
            None,
            query,
            secure,
            post,
        );
    }
    let secret = panel_config.jwt_secret.trim();
    let mut response = match bind_cookie::target(panel, request.headers()).await {
        Some(id) if !secret.is_empty() => start(
            &state.config.linuxdo_connect,
            &client,
            Some((id, secret)),
            query,
            secure,
            post,
        ),
        _ => failure(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "authentication required",
        ),
    };
    // Do not mint state cookies for a rejected handoff. Expire the path-scoped
    // bearer on every attempt; this does not revoke the original access JWT.
    response.headers_mut().append(
        SET_COOKIE,
        scoped(bind_cookie::NAME, "", OAUTH_PATH, secure),
    );
    response
}
