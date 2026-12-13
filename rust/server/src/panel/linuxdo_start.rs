//! LinuxDo browser binding start only. Generate a 302, never follow it or
//! exchange credentials here. The callback is a separate state transition.
use super::{
    AppState, Panel,
    bind_cookie::{self, OAUTH_PATH, scoped},
    handler_error,
};
use crate::{
    auth_http::failure,
    config::{LinuxDoConnect, oauth_url},
    profile::{local_return_path, query_escape},
};
use axum::{
    extract::{Request, State},
    http::{
        HeaderValue, StatusCode,
        header::{CACHE_CONTROL, LOCATION, REFERRER_POLICY, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use sub2api_store::settings::SettingsLimits;

#[path = "linuxdo_callback.rs"]
mod callback;
pub(crate) use callback::callback;

enum Entry {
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
    entry: Entry,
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
    let values = repo.get_many(KEYS).await.map_err(|_| error())?;
    // BackendModeAuthGuard allows callbacks but not self-service starts.
    if matches!(entry, Entry::Bind) && values.get("backend_mode_enabled") == Some("true") {
        return Err(handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Backend mode is active. Registration and self-service auth flows are disabled.",
        ));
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

fn start(
    config: &LinuxDoConnect,
    client: &Client,
    id: i64,
    secret: &str,
    query: &str,
    secure: bool,
) -> Response {
    if query.len() > 16384 {
        return failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "REQUEST_TOO_LARGE",
            "request too large",
        );
    }
    let (mut redirect, mut promo) = (None, None);
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "redirect" if redirect.is_none() => redirect = Some(value),
            "promo_code" if promo.is_none() => promo = Some(value),
            _ => {}
        }
    }
    let redirect = redirect
        .as_deref()
        .map(str::trim)
        .filter(|p| local_return_path(p) && !p.contains("://"))
        .unwrap_or("/dashboard");
    let promo = promo.as_deref().unwrap_or_default().trim();
    if promo.len() > 2048 {
        return failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "REQUEST_TOO_LARGE",
            "request too large",
        );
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
    let payload = id.to_string();
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let signature = B64.encode(hmac::sign(&key, payload.as_bytes()).as_ref());
    let signed = format!("{payload}.{signature}");
    let mut response = StatusCode::FOUND.into_response();
    let headers = response.headers_mut();
    headers.insert(LOCATION, url);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    let mut put = |name, path, value: &str| {
        headers.append(SET_COOKIE, scoped(name, &B64.encode(value), path, secure));
    };
    put("linuxdo_oauth_state", PATH, &state);
    put("linuxdo_oauth_redirect", PATH, redirect);
    put("linuxdo_oauth_intent", PATH, "bind_current_user");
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
    // Axum routes HEAD through GET unless explicitly guarded. Never rotate
    // browser state on metadata probes.
    if request.method() != axum::http::Method::GET {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(axum::http::header::ALLOW, "GET")],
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
    let client = match client(panel, Entry::Bind, state.linuxdo_mock.as_ref()).await {
        Ok(client) => client,
        Err(e) => return e,
    };
    let secure = bind_cookie::secure(&request);
    let secret = panel_config.jwt_secret.trim();
    let mut response = match bind_cookie::target(panel, request.headers()).await {
        Some(id) if !secret.is_empty() => start(
            &state.config.linuxdo_connect,
            &client,
            id,
            secret,
            request.uri().query().unwrap_or_default(),
            secure,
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
