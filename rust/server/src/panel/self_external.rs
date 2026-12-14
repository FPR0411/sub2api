//! Offline browser preparation and callback preflight only. No discovery,
//! exchange, identity, pending grant or login is implemented by these routes.
use super::{
    AppState, Panel,
    bind_cookie::{self, OAUTH_PATH, scoped},
    handler_error,
};
use crate::{
    auth_http::{clock, failure, success},
    config::oauth_url,
    profile::{local_return_path, query_escape},
};
use axum::{
    Router,
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::{
        HeaderValue, Method, StatusCode,
        header::{CACHE_CONTROL, LOCATION, REFERRER_POLICY, SET_COOKIE},
    },
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reqwest::Url;
use ring::hmac;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use sub2api_store::settings::{SettingsLimits, SettingsValues};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provider {
    Github,
    Google,
    Oidc,
    Dingtalk,
    Wechat,
}

impl Provider {
    fn name(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Google => "google",
            Self::Oidc => "oidc",
            Self::Dingtalk => "dingtalk",
            Self::Wechat => "wechat",
        }
    }
    fn email(self) -> bool {
        matches!(self, Self::Github | Self::Google)
    }
    fn prefix(self) -> &'static str {
        match self {
            Self::Github => "github_oauth_",
            Self::Google => "google_oauth_",
            Self::Oidc => "oidc_connect_",
            Self::Dingtalk => "dingtalk_connect_",
            Self::Wechat => "wechat_connect_",
        }
    }
    fn keys(self) -> Vec<String> {
        let mut fields = vec!["enabled", "redirect_url"];
        if self != Self::Wechat {
            fields.extend(["client_id", "client_secret"]);
        }
        if self != Self::Dingtalk {
            fields.push("frontend_redirect_url");
        }
        match self {
            Self::Wechat => fields.extend([
                "app_id",
                "app_secret",
                "open_enabled",
                "open_app_id",
                "open_app_secret",
                "mp_enabled",
                "mp_app_id",
                "mp_app_secret",
                "mobile_enabled",
                "mobile_app_id",
                "mobile_app_secret",
                "mode",
                "scopes",
            ]),
            Self::Oidc => fields.extend([
                "issuer_url",
                "discovery_url",
                "authorize_url",
                "token_url",
                "userinfo_url",
                "jwks_url",
                "scopes",
                "token_auth_method",
                "validate_id_token",
                "use_pkce",
                "clock_skew_seconds",
                "allowed_signing_algs",
            ]),
            _ => (),
        }
        let mut keys: Vec<_> = fields
            .into_iter()
            .map(|f| format!("{}{f}", self.prefix()))
            .collect();
        if self == Self::Wechat {
            keys.push("api_base_url".into());
        }
        keys
    }
}

pub(crate) fn routes(mut router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    use Provider::*;
    for p in [Github, Google, Oidc, Dingtalk, Wechat] {
        let path = format!("{OAUTH_PATH}/{}", p.name());
        let login = move |state, req| begin(state, req, p, false);
        router = router.route(&format!("{path}/start"), get(login).post(login));
        router = router.route(
            &format!("{path}/callback"),
            get(move |state, req| callback(state, req, p)),
        );
        if !p.email() {
            router = router.route(
                &format!("{path}/bind/start"),
                get(move |state, req| begin(state, req, p, true)),
            );
        }
    }
    wechat_payment::routes(router)
}

mod wechat_payment;

fn unavailable() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "SERVICE_UNAVAILABLE",
        "service temporarily unavailable",
    )
}
fn invalid() -> Response {
    failure(
        StatusCode::INTERNAL_SERVER_ERROR,
        "OAUTH_CONFIG_INVALID",
        "oauth configuration invalid",
    )
}
fn oversized() -> Response {
    failure(
        StatusCode::PAYLOAD_TOO_LARGE,
        "REQUEST_TOO_LARGE",
        "request too large",
    )
}

async fn post_budget(panel: &Panel, p: Provider, req: &mut Request) -> Result<(), Response> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|v| v.0.ip().to_string())
        .unwrap_or_default();
    if !panel
        .auth_state
        .allow(&format!("oauth-{}-start", p.name()), &peer, 20, clock()?)
    {
        return Err((StatusCode::TOO_MANY_REQUESTS,[("retry-after","60")],axum::Json(json!({"error":"rate limit exceeded","message":"Too many requests, please try again later"}))).into_response());
    }
    // Body carries captcha proof only. Neither client settings nor intent may
    // be supplied in it. Never trust an unverified proof or log its contents.
    tokio::time::timeout(
        Duration::from_secs(2),
        to_bytes(std::mem::take(req.body_mut()), 16 * 1024),
    )
    .await
    .map_err(|_| {
        handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: body timed out",
        )
    })?
    .map_err(|_| oversized())?;
    Ok(())
}

async fn begin(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    p: Provider,
    force_bind: bool,
) -> Response {
    let post = req.method() == Method::POST && !force_bind;
    if req.method() != Method::GET && !post {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    // The opt-in is not deserializable. Ordinary deployments must not send a
    // browser into a flow whose callback this server cannot yet authenticate.
    let Some(cfg) = state
        .config
        .panel
        .as_ref()
        .filter(|cfg| cfg.local_external_fixture)
    else {
        return failure(
            StatusCode::NOT_IMPLEMENTED,
            "OAUTH_CALLBACK_UNSUPPORTED",
            "external oauth callback is unsupported in this build",
        );
    };
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    let Ok(repo) = panel.store.settings(SettingsLimits {
        value_bytes: 16384,
        output_bytes: 65536,
        ..Default::default()
    }) else {
        return unavailable();
    };
    let keys = p.keys();
    let mut requested: Vec<_> = keys.iter().map(String::as_str).collect();
    requested.push("backend_mode_enabled");
    if !force_bind {
        requested.extend([
            "turnstile_enabled",
            "tencent_captcha_enabled",
            "aliyun_captcha_enabled",
        ]);
    }
    let Ok(values) = repo.get_many(&requested).await else {
        return unavailable();
    };
    if values.get("backend_mode_enabled") == Some("true") {
        return handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Backend mode is active. Registration and self-service auth flows are disabled.",
        );
    }
    if post && let Err(e) = post_budget(panel, p, &mut req).await {
        return e;
    }
    let tencent = values.get("tencent_captcha_enabled") == Some("true");
    let aliyun = values.get("aliyun_captcha_enabled") == Some("true");
    if !force_bind && (tencent || aliyun) {
        if tencent && aliyun || values.get("turnstile_enabled") == Some("true") {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "CAPTCHA_PROVIDER_CONFLICT",
                "multiple captcha providers are enabled",
            );
        }
        return failure(
            StatusCode::NOT_IMPLEMENTED,
            "CAPTCHA_UNSUPPORTED",
            "captcha verification is unsupported in this build",
        );
    }
    let Ok(args) = super::usage_args(&req) else {
        return oversized();
    };
    let param = |name: &str| args.get(name).map(|s| s.trim()).unwrap_or_default();
    let mode = if p == Provider::Wechat {
        match param("mode").to_ascii_lowercase().as_str() {
            "open" => "open",
            "mp" => "mp",
            "" if req
                .headers()
                .get("user-agent")
                .and_then(|s| s.to_str().ok())
                .is_some_and(|s| s.to_ascii_lowercase().contains("micromessenger")) =>
            {
                "mp"
            }
            "" => "open",
            _ => {
                return failure(
                    StatusCode::BAD_REQUEST,
                    "INVALID_MODE",
                    "wechat oauth mode must be open or mp",
                );
            }
        }
    } else {
        ""
    };
    let client = match Client::load(p, &values, mode) {
        Ok(client) => client,
        Err(_) if p == Provider::Dingtalk => {
            return (
                StatusCode::FOUND,
                [(
                    LOCATION,
                    "/auth/dingtalk/callback#error=dingtalk_not_enabled",
                )],
            )
                .into_response();
        }
        Err(err) => return err,
    };
    let intent = match param("intent").to_ascii_lowercase().as_str() {
        _ if force_bind => "bind_current_user",
        "bind" | "bind_current_user" if !p.email() => "bind_current_user",
        "adopt" | "adopt_existing_user_by_email" if p == Provider::Wechat => {
            "adopt_existing_user_by_email"
        }
        _ => "login",
    };
    let secure = bind_cookie::secure(&req);
    let binding = intent == "bind_current_user";
    let mut response = if binding {
        let secret = cfg.jwt_secret.trim();
        match bind_cookie::target(panel, req.headers()).await {
            Some(id) if !secret.is_empty() => {
                let payload = id.to_string();
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
                let signature = B64.encode(hmac::sign(&key, payload.as_bytes()).as_ref());
                client.start(
                    &args,
                    intent,
                    &format!("{payload}.{signature}"),
                    secret,
                    secure,
                    post,
                )
            }
            _ => failure(
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "authentication required",
            ),
        }
    } else {
        client.start(&args, intent, "", cfg.jwt_secret.trim(), secure, post)
    };
    if binding {
        response.headers_mut().append(
            SET_COOKIE,
            scoped(bind_cookie::NAME, "", OAUTH_PATH, secure),
        );
    }
    response
}

// An authorization request never needs to retain the client secret.
struct Client {
    provider: Provider,
    mode: &'static str,
    id: String,
    endpoint: Url,
    callback: String,
    scope: String,
    pkce: bool,
    nonce: bool,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)
}
fn safe_path(path: &str) -> bool {
    local_return_path(path)
        && !path.contains("://")
        && !path.to_ascii_lowercase().starts_with("/%2f")
        && !path.to_ascii_lowercase().starts_with("/%5c")
}
fn disabled(p: Provider) -> Response {
    failure(
        StatusCode::NOT_FOUND,
        "OAUTH_DISABLED",
        if p == Provider::Wechat {
            "wechat oauth is disabled"
        } else {
            "oauth login is disabled"
        },
    )
}

impl Client {
    #[allow(clippy::result_large_err)]
    fn load(p: Provider, values: &SettingsValues, mode: &'static str) -> Result<Self, Response> {
        let raw = |field: &str| values.get(&format!("{}{field}", p.prefix()));
        let get = |field: &str| raw(field).unwrap_or_default().trim();
        let enabled = if p == Provider::Wechat {
            get("enabled") == "true"
        } else {
            raw("enabled") == Some("true")
        };
        if !enabled {
            return Err(disabled(p));
        }
        let frontend = get("frontend_redirect_url");
        if !frontend.is_empty() && !safe_path(frontend) && oauth_url(frontend).is_none() {
            return Err(invalid());
        }
        if p == Provider::Wechat {
            return Self::wechat(values, mode);
        }
        let id = get("client_id");
        let callback = get("redirect_url");
        if !valid_id(id) || oauth_url(callback).is_none() {
            return Err(invalid());
        }
        let mut pkce = false;
        let mut nonce = false;
        let mut public = false;
        let (authorize, scope) = match p {
            Provider::Github => (
                "https://github.com/login/oauth/authorize",
                "read:user user:email",
            ),
            Provider::Google => (
                "https://accounts.google.com/o/oauth2/v2/auth",
                "openid email profile",
            ),
            Provider::Dingtalk => ("https://login.dingtalk.com/oauth2/auth", "openid"),
            Provider::Wechat => unreachable!(),
            Provider::Oidc => {
                let flag = |k: &str| match raw(k) {
                    Some("false") => Ok(false),
                    Some("true") | None => Ok(true),
                    _ => Err(invalid()),
                };
                pkce = flag("use_pkce")?;
                nonce = flag("validate_id_token")?;
                let scope = match get("scopes") {
                    "" => "openid email profile",
                    v => v,
                };
                if scope.len() > 2048
                    || scope.chars().any(char::is_control)
                    || !scope
                        .split_whitespace()
                        .any(|v| v.eq_ignore_ascii_case("openid"))
                {
                    return Err(invalid());
                }
                let skew = get("clock_skew_seconds");
                if !skew.is_empty() && !skew.parse::<u16>().is_ok_and(|n| n <= 600) {
                    return Err(invalid());
                }
                public = match get("token_auth_method").to_ascii_lowercase().as_str() {
                    "" | "client_secret_post" | "client_secret_basic" => false,
                    "none" if pkce => true,
                    _ => return Err(invalid()),
                };
                if oauth_url(get("issuer_url")).is_none() {
                    return Err(invalid());
                }
                for key in ["discovery_url", "userinfo_url", "jwks_url", "token_url"] {
                    if !get(key).is_empty() && oauth_url(get(key)).is_none() {
                        return Err(invalid());
                    }
                }
                if get("authorize_url").is_empty()
                    || get("token_url").is_empty()
                    || nonce && get("jwks_url").is_empty()
                {
                    return Err(failure(
                        StatusCode::NOT_IMPLEMENTED,
                        "OIDC_DISCOVERY_UNSUPPORTED",
                        "offline oauth start requires explicit provider endpoints",
                    ));
                }
                (get("authorize_url"), scope)
            }
        };
        if !public && get("client_secret").is_empty() {
            return Err(invalid());
        }
        let endpoint = oauth_url(authorize).ok_or_else(invalid)?;
        Ok(Self {
            provider: p,
            mode,
            id: id.into(),
            endpoint,
            callback: callback.into(),
            scope: scope.into(),
            pkce,
            nonce,
        })
    }

    #[allow(clippy::result_large_err)]
    fn wechat(values: &SettingsValues, mode: &'static str) -> Result<Self, Response> {
        let get = |field: &str| {
            values
                .get(&format!("wechat_connect_{field}"))
                .unwrap_or_default()
                .trim()
        };
        let modes = ["open", "mp", "mobile"];
        let legacy = match get("mode").to_ascii_lowercase().as_str() {
            "mp" => "mp",
            "mobile" => "mobile",
            _ => "open",
        };
        let configured = modes
            .iter()
            .any(|kind| !get(&format!("{kind}_enabled")).is_empty());
        let enabled = |kind: &str| {
            if configured {
                get(&format!("{kind}_enabled")) == "true"
            } else {
                kind == legacy
            }
        };
        if !enabled("open") && !enabled("mp") {
            return Err(disabled(Provider::Wechat));
        }
        let attr = |kind: &str, field: &str| match get(&format!("{kind}_{field}")) {
            "" => get(field),
            v => v,
        };
        for kind in modes {
            if enabled(kind)
                && (!valid_id(attr(kind, "app_id")) || attr(kind, "app_secret").is_empty())
            {
                return Err(invalid());
            }
        }
        if !enabled(mode) {
            return Err(disabled(Provider::Wechat));
        }
        let mut callback = get("redirect_url").to_owned();
        if callback.is_empty() {
            // Never infer a callback origin from an untrusted Host or proxy header.
            let mut base = oauth_url(values.get("api_base_url").unwrap_or_default().trim())
                .ok_or_else(invalid)?;
            base.set_query(None);
            let path = base.path().trim_end_matches('/');
            let prefix = path.strip_suffix("/api/v1").unwrap_or(path);
            callback = format!(
                "{}{prefix}{OAUTH_PATH}/wechat/callback",
                base.origin().ascii_serialization()
            );
        }
        if oauth_url(&callback).is_none() {
            return Err(invalid());
        }
        let (authorize, scope) = if mode == "mp" {
            let stored_mp = match legacy {
                "mp" => true,
                "mobile" if enabled("mobile") => false,
                _ => !enabled("open"),
            };
            let scope = if stored_mp && get("scopes") == "snsapi_base" {
                "snsapi_base"
            } else {
                "snsapi_userinfo"
            };
            ("https://open.weixin.qq.com/connect/oauth2/authorize", scope)
        } else {
            (
                "https://open.weixin.qq.com/connect/qrconnect",
                "snsapi_login",
            )
        };
        Ok(Self {
            provider: Provider::Wechat,
            mode,
            id: attr(mode, "app_id").into(),
            endpoint: oauth_url(authorize).ok_or_else(invalid)?,
            callback,
            scope: scope.into(),
            pkce: false,
            nonce: false,
        })
    }
}

fn random() -> Option<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(B64.encode(bytes))
}

impl Client {
    fn authorize(&self, state: &str, verifier: &str, nonce: &str) -> Option<String> {
        let mut url = self.endpoint.clone();
        let mut params = BTreeMap::<String, Vec<String>>::new();
        for (key, value) in url.query_pairs() {
            match key.to_ascii_lowercase().as_str() {
                "client_secret" | "client_assertion" | "access_token" | "refresh_token"
                | "id_token" | "code_verifier" => return None,
                "response_type"
                | "client_id"
                | "appid"
                | "scope"
                | "redirect_uri"
                | "state"
                | "nonce"
                | "code_challenge"
                | "code_challenge_method" => continue,
                _ => params
                    .entry(key.into_owned())
                    .or_default()
                    .push(value.into_owned()),
            }
        }
        let mut set = |key: &str, value: &str| {
            params.insert(key.into(), vec![value.into()]);
        };
        set("response_type", "code");
        set(
            if self.provider == Provider::Wechat {
                "appid"
            } else {
                "client_id"
            },
            &self.id,
        );
        set("redirect_uri", &self.callback);
        set("state", state);
        set("scope", &self.scope);
        if !verifier.is_empty() {
            set(
                "code_challenge",
                &B64.encode(Sha256::digest(verifier.as_bytes())),
            );
            set("code_challenge_method", "S256");
        }
        if !nonce.is_empty() {
            set("nonce", nonce);
        }
        if self.provider == Provider::Dingtalk {
            set("prompt", "consent");
        }
        let mut query = String::new();
        for (key, values) in params {
            let key = query_escape(&key);
            for value in values {
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(&key);
                query.push('=');
                query.push_str(&query_escape(&value));
                if query.len() > 8192 {
                    return None;
                }
            }
        }
        url.set_query(Some(&query));
        if self.provider == Provider::Wechat {
            url.set_fragment(Some("wechat_redirect"));
        }
        (url.as_str().len() <= 8192).then(|| url.to_string())
    }

    fn start(
        &self,
        args: &BTreeMap<String, String>,
        intent: &str,
        signed: &str,
        secret: &str,
        secure: bool,
        post: bool,
    ) -> Response {
        let param = |k: &str| args.get(k).map(|s| s.trim()).unwrap_or_default();
        let redirect = match param("redirect") {
            v if safe_path(v) => v,
            _ => "/dashboard",
        };
        let promo = param("promo_code");
        let aff = match param("aff_code") {
            "" => param("aff"),
            v => v,
        };
        if promo.len() > 2048 || self.provider.email() && aff.len() > 2048 {
            return oversized();
        }
        let generate = |enabled: bool| {
            if enabled {
                random()
            } else {
                Some(String::new())
            }
        };
        let mut prefix = [0u8; 16];
        let (Ok(()), Some(browser), Some(verifier), Some(nonce)) = (
            getrandom::fill(&mut prefix),
            generate(!self.provider.email()),
            generate(self.pkce),
            generate(self.nonce),
        ) else {
            return failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OAUTH_STATE_GEN_FAILED",
                "failed to prepare oauth state",
            );
        };
        let state = self.bound_state(
            secret,
            &prefix,
            &[&browser, &verifier, &nonce, intent, signed],
        );
        let Some(url) = self.authorize(&state, &verifier, &nonce) else {
            return invalid();
        };
        let mut r = if post {
            success(json!({"authorize_url":url}))
        } else {
            let Ok(location) = HeaderValue::from_str(&url) else {
                return invalid();
            };
            (StatusCode::FOUND, [(LOCATION, location)]).into_response()
        };
        let headers = r.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        let mut put = |name, path, value: &str| {
            headers.append(SET_COOKIE, scoped(name, &B64.encode(value), path, secure));
        };
        put("oauth_promo_code", OAUTH_PATH, promo);
        if self.provider.email() {
            put("email_oauth_state", OAUTH_PATH, &state);
            put("email_oauth_redirect", OAUTH_PATH, redirect);
            put("email_oauth_provider", OAUTH_PATH, self.provider.name());
            put("email_oauth_affiliate", OAUTH_PATH, aff);
        } else {
            put("oauth_pending_browser_session", OAUTH_PATH, &browser);
            put("oauth_pending_session", OAUTH_PATH, "");
            let [path, state_key, redirect_key, intent_key, bind_key] = self.provider.cookies();
            put(state_key, path, &state);
            put(redirect_key, path, redirect);
            put(intent_key, path, intent);
            put(bind_key, path, signed);
            if self.pkce {
                put("oidc_oauth_verifier", path, &verifier);
            }
            if self.nonce {
                put("oidc_oauth_nonce", path, &nonce);
            }
            if self.provider == Provider::Wechat {
                put("wechat_oauth_mode", path, self.mode);
            }
        }
        r
    }
}

impl Provider {
    fn cookies(self) -> [&'static str; 5] {
        match self {
            Provider::Oidc => [
                "/api/v1/auth/oauth/oidc",
                "oidc_oauth_state",
                "oidc_oauth_redirect",
                "oidc_oauth_intent",
                "oidc_oauth_bind_user",
            ],
            Provider::Wechat => [
                "/api/v1/auth/oauth/wechat",
                "wechat_oauth_state",
                "wechat_oauth_redirect",
                "wechat_oauth_intent",
                "wechat_oauth_bind_user",
            ],
            Provider::Dingtalk => [
                "/api/v1/auth/oauth/dingtalk",
                "dingtalk_oauth_state",
                "dingtalk_oauth_redirect",
                "dingtalk_oauth_intent",
                "dingtalk_oauth_bind_user",
            ],
            _ => unreachable!(),
        }
    }
}

impl Client {
    // Keep the wire format of a 32-byte random state. Authenticate the random
    // prefix and the start context together: a shared browser cookie from a
    // second tab, a renamed provider cookie or a changed intent cannot be mixed
    // into this flow. This authenticates no upstream identity.
    fn bound_state(&self, secret: &str, prefix: &[u8], fields: &[&str]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let mut mac = hmac::Context::with_key(&key);
        mac.update(b"external-oauth-start-v1");
        mac.update(prefix);
        for field in [
            self.provider.name(),
            self.mode,
            self.id.as_str(),
            self.callback.as_str(),
            self.endpoint.as_str(),
            self.scope.as_str(),
        ]
        .into_iter()
        .chain(fields.iter().copied())
        {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field.as_bytes());
        }
        let tag = mac.sign();
        // 128-bit random prefix followed by a 128-bit truncated HMAC.
        B64.encode([prefix, &tag.as_ref()[..16]].concat())
    }
}

fn read_cookie(req: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let mut values = bind_cookie::pairs(req).filter(|(k, _)| *k == name);
    let (_, raw) = values.next()?;
    if values.next().is_some() || raw.is_empty() || raw.len() > 4096 {
        return None;
    }
    let text = String::from_utf8(B64.decode(raw).ok()?).ok()?;
    (!text.chars().any(char::is_control)).then_some(text)
}

fn nonce_valid(text: &str) -> bool {
    text.len() == 43 && B64.decode(text).is_ok_and(|bytes| bytes.len() == 32)
}

fn bind_id(signed: &str, secret: &str) -> Option<i64> {
    let (payload, mac) = signed.split_once('.')?;
    let id = payload.parse::<i64>().ok()?;
    if secret.is_empty() || id <= 0 || payload != id.to_string() || !nonce_valid(mac) {
        return None;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, payload.as_bytes(), &B64.decode(mac).ok()?).ok()?;
    Some(id)
}

fn frontend(p: Provider, values: &SettingsValues) -> &str {
    let configured = values
        .get(&format!("{}frontend_redirect_url", p.prefix()))
        .unwrap_or_default()
        .trim();
    if !configured.is_empty()
        && !configured.contains('#')
        && (safe_path(configured) || oauth_url(configured).is_some())
    {
        return configured;
    }
    match p {
        Provider::Github | Provider::Google => "/auth/oauth/callback",
        Provider::Dingtalk => "/auth/dingtalk/callback",
        Provider::Wechat => "/auth/wechat/callback",
        Provider::Oidc => "/auth/oidc/callback",
    }
}

fn fragment(text: &str) -> String {
    let text = text.trim();
    let mut end = text.len().min(512);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    // Go assigns url.Values.Encode() to URL.Fragment, escaping '%' again.
    query_escape(&text[..end]).replace('%', "%25")
}

fn redirect(front: &str, kind: &str, message: &str, description: &str) -> Response {
    let mut url = format!("{front}#error={kind}");
    if !description.trim().is_empty() {
        url.push_str("&error_description=");
        url.push_str(&fragment(description));
    }
    url.push_str("&error_message=");
    url.push_str(&fragment(message));
    let Ok(location) = HeaderValue::from_str(&url) else {
        return invalid();
    };
    (StatusCode::FOUND, [(LOCATION, location)]).into_response()
}

fn clear_flow(r: &mut Response, p: Provider, secure: bool) {
    let mut clear = |name, path| {
        r.headers_mut()
            .append(SET_COOKIE, scoped(name, "", path, secure));
    };
    clear("oauth_promo_code", OAUTH_PATH);
    if p.email() {
        for name in [
            "email_oauth_state",
            "email_oauth_provider",
            "email_oauth_redirect",
            "email_oauth_affiliate",
        ] {
            clear(name, OAUTH_PATH);
        }
    } else {
        let [path, state, redirect, intent, bind] = p.cookies();
        for name in [state, redirect, intent, bind] {
            clear(name, path);
        }
        if p == Provider::Oidc {
            clear("oidc_oauth_verifier", path);
            clear("oidc_oauth_nonce", path);
        }
        if p == Provider::Wechat {
            clear("wechat_oauth_mode", path);
        }
    }
}

async fn callback(State(state): State<Arc<AppState>>, req: Request, p: Provider) -> Response {
    if req.method() != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(cfg) = state
        .config
        .panel
        .as_ref()
        .filter(|cfg| cfg.local_external_fixture)
    else {
        return failure(
            StatusCode::NOT_IMPLEMENTED,
            "OAUTH_CALLBACK_UNSUPPORTED",
            "external oauth callback is unsupported in this build",
        );
    };
    let Some(panel) = state.panel.as_ref() else {
        return unavailable();
    };
    let Ok(args) = super::usage_args(&req) else {
        return oversized();
    };
    let Ok(repo) = panel.store.settings(SettingsLimits {
        value_bytes: 16384,
        output_bytes: 65536,
        ..Default::default()
    }) else {
        return unavailable();
    };
    let keys = p.keys();
    let requested: Vec<_> = keys.iter().map(String::as_str).collect();
    let Ok(values) = repo.get_many(&requested).await else {
        return unavailable();
    };
    let front = frontend(p, &values);
    let mode = if p == Provider::Wechat {
        match read_cookie(req.headers(), "wechat_oauth_mode").as_deref() {
            Some("mp") => "mp",
            Some("open") => "open",
            _ => "",
        }
    } else {
        ""
    };
    // WeChat checks the mode and effective config after state and browser
    // validation. The other providers reject bad config before query handling.
    let config = Client::load(p, &values, mode);
    if p != Provider::Wechat
        && let Err(e) = config
    {
        return e;
    }
    let param = |k: &str| args.get(k).map(|v| v.trim()).unwrap_or_default();
    let error = param("error");
    let code = param("code");
    let csrf = param("state");
    let mut response = if !error.is_empty() {
        // Never forward the raw query, authentication material or user-supplied
        // redirect target into the error fragment.
        let safe = |s: &str| {
            let lower = s.to_ascii_lowercase();
            !s.chars().any(char::is_control)
                && ![code, csrf].iter().any(|v| !v.is_empty() && s.contains(*v))
                && ![
                    "access_token",
                    "refresh_token",
                    "client_secret",
                    "id_token",
                    "code_verifier",
                    "bearer ",
                ]
                .iter()
                .any(|v| lower.contains(*v))
        };
        let msg = if safe(error) { error } else { "provider_error" };
        let desc = param("error_description");
        redirect(
            front,
            "provider_error",
            msg,
            if safe(desc) { desc } else { "" },
        )
    } else if code.is_empty() || csrf.is_empty() {
        redirect(front, "missing_params", "missing code/state", "")
    } else {
        let mut result = validate_callback(
            req.headers(),
            p,
            csrf,
            front,
            config,
            panel,
            cfg.jwt_secret.trim(),
        )
        .await;
        // Like Go's deferred cleanup, consume only after code + state exist.
        // Never issue or replace shared pending browser/session credentials.
        clear_flow(&mut result, p, bind_cookie::secure(&req));
        result
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

async fn validate_callback(
    req: &axum::http::HeaderMap,
    p: Provider,
    csrf: &str,
    front: &str,
    config: Result<Client, Response>,
    panel: &Panel,
    secret: &str,
) -> Response {
    use subtle::ConstantTimeEq;
    let fail = |kind: &str, msg: &str| redirect(front, kind, msg, "");
    let state_key = if p.email() {
        "email_oauth_state"
    } else {
        p.cookies()[1]
    };
    let bad_state = || {
        if p == Provider::Dingtalk {
            fail("csrf", "state mismatch")
        } else {
            fail("invalid_state", "invalid oauth state")
        }
    };
    if !nonce_valid(csrf)
        || !read_cookie(req, state_key)
            .is_some_and(|s| bool::from(s.as_bytes().ct_eq(csrf.as_bytes())))
    {
        return bad_state();
    }
    let mut browser = String::new();
    let mut intent = String::from("login");
    let mut signed = String::new();
    if p.email() {
        if !read_cookie(req, "email_oauth_provider")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(p.name()))
        {
            return fail("invalid_state", "invalid oauth provider");
        }
    } else {
        browser = read_cookie(req, "oauth_pending_browser_session").unwrap_or_default();
        if !nonce_valid(&browser) {
            return fail(
                "missing_browser_session",
                if p == Provider::Dingtalk {
                    "missing browser session cookie"
                } else {
                    "missing oauth browser session"
                },
            );
        }
        if p == Provider::Wechat
            && !matches!(
                read_cookie(req, "wechat_oauth_mode").as_deref(),
                Some("open" | "mp")
            )
        {
            return fail("invalid_state", "missing oauth mode");
        }
        let [_, _, _, intent_key, bind_key] = p.cookies();
        intent = read_cookie(req, intent_key).unwrap_or_default();
        if intent == "bind_current_user" {
            signed = read_cookie(req, bind_key).unwrap_or_default();
            if bind_id(&signed, secret).is_none() {
                return fail("invalid_state", "invalid oauth bind target");
            }
        } else if bind_cookie::pairs(req).any(|(name, _)| name == bind_key)
            || !(intent == "login"
                || p == Provider::Wechat && intent == "adopt_existing_user_by_email")
        {
            return fail("invalid_state", "invalid oauth bind target");
        }
    }
    let client = match config {
        Ok(c) => c,
        Err(e) if e.status() == StatusCode::NOT_FOUND => {
            return redirect(
                front,
                "provider_error",
                "OAUTH_DISABLED",
                "wechat oauth is disabled",
            );
        }
        Err(_) => {
            return redirect(
                front,
                "provider_error",
                "OAUTH_CONFIG_INVALID",
                "wechat oauth configuration invalid",
            );
        }
    };
    let mut verifier = String::new();
    let mut nonce = String::new();
    if client.pkce {
        verifier = read_cookie(req, "oidc_oauth_verifier").unwrap_or_default();
        if !nonce_valid(&verifier) {
            return fail("missing_verifier", "missing pkce verifier");
        }
    }
    if client.nonce {
        nonce = read_cookie(req, "oidc_oauth_nonce").unwrap_or_default();
        if !nonce_valid(&nonce) {
            return fail("missing_nonce", "missing oauth nonce");
        }
    }
    let Ok(raw_state) = B64.decode(csrf) else {
        return bad_state();
    };
    let expected = client.bound_state(
        secret,
        &raw_state[..16],
        &[&browser, &verifier, &nonce, &intent, &signed],
    );
    if !bool::from(expected.as_bytes().ct_eq(csrf.as_bytes())) {
        return fail("invalid_state", "invalid oauth state");
    }
    if let Some(id) = bind_id(&signed, secret)
        && !panel
            .store
            .identity_by_id(id)
            .await
            .is_ok_and(|u| u.status == "active")
    {
        return fail("invalid_state", "invalid oauth bind target");
    }
    // A syntactically valid code and browser context are not identity proof.
    failure(
        StatusCode::NOT_IMPLEMENTED,
        "OAUTH_EXCHANGE_UNSUPPORTED",
        "external oauth token exchange is not supported in this build",
    )
}
