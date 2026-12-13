//! Only a configured loopback fixture may exchange codes. A valid envelope is
//! neither evidence of an upstream identity nor a completed account link.
use super::{Entry, PATH, client};
use crate::panel::linuxdo_exchange::{ExchangeError, MockExchange};
use crate::{
    AppState,
    auth_http::failure,
    panel::bind_cookie::{self, OAUTH_PATH, scoped},
    profile::query_escape,
};
use axum::{
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode,
        header::{ALLOW, CACHE_CONTROL, LOCATION, PRAGMA, REFERRER_POLICY, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac;
use std::{borrow::Cow, sync::Arc};
use sub2api_store::{LocalStore, profile::LinuxDoFixtureIntent};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
#[path = "linuxdo_pending.rs"]
mod pending;

struct Flow<'a> {
    pkce: bool,
    secret: &'a str,
    mock: Option<(&'a MockExchange, &'a str)>,
    fixture: Option<&'a LocalStore>,
    secure: bool,
}

const STATE: &str = "linuxdo_oauth_state";
const VERIFIER: &str = "linuxdo_oauth_verifier";
const INTENT: &str = "linuxdo_oauth_intent";
const TARGET: &str = "linuxdo_oauth_bind_user";

#[derive(Default)]
struct Params<'a> {
    error: Option<Cow<'a, str>>,
    description: Option<Cow<'a, str>>,
    code: Option<Cow<'a, str>>,
    state: Option<Cow<'a, str>>,
}
impl<'a> Params<'a> {
    fn parse(query: &'a str) -> Self {
        let mut result = Self::default();
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            let slot = match name.as_ref() {
                "error" => &mut result.error,
                "error_description" => &mut result.description,
                "code" => &mut result.code,
                "state" => &mut result.state,
                _ => continue,
            };
            slot.get_or_insert(value);
        }
        result
    }
}

// Go assigns url.Values.Encode() to URL.Fragment. Its second escaping pass
// preserves '+' and escapes the percent signs again. The destination is fixed.
fn value(input: &str) -> String {
    let input = input.trim();
    let mut n = input.len().min(512);
    while !input.is_char_boundary(n) {
        n -= 1;
    }
    query_escape(&input[..n]).replace('%', "%25")
}
fn redirect(kind: &'static str, message: &str, description: &str) -> Response {
    let mut location = format!("/auth/linuxdo/callback#error={kind}");
    if !description.trim().is_empty() {
        location.push_str("&error_description=");
        location.push_str(&value(description));
    }
    location.push_str("&error_message=");
    location.push_str(&value(message));
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(
        LOCATION,
        HeaderValue::from_str(&location).expect("fixed path and escaped fragment"),
    );
    response
}
fn cookie(headers: &HeaderMap, name: &str) -> Option<Zeroizing<String>> {
    let (_, raw) = bind_cookie::pairs(headers).find(|(key, _)| *key == name)?;
    if raw.is_empty() || raw.len() > 4096 {
        return None;
    }
    let text = Zeroizing::new(String::from_utf8(B64.decode(raw).ok()?).ok()?);
    if text.contains('\0') || text.trim().is_empty() {
        return None;
    }
    Some(text)
}
fn nonce(s: &str) -> bool {
    s.len() == 43 && B64.decode(s).is_ok_and(|data| data.len() == 32)
}
fn valid_verifier(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}
fn signed_id(signed: &str, secret: &str) -> Option<i64> {
    if secret.is_empty() {
        return None;
    }
    let (payload, mac) = signed.trim().split_once('.')?;
    let id = payload.parse::<i64>().ok()?;
    if id <= 0 || payload != id.to_string() || mac.len() != 43 {
        return None;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, payload.as_bytes(), &B64.decode(mac).ok()?).ok()?;
    Some(id)
}
fn login_unsupported() -> Response {
    failure(
        StatusCode::NOT_IMPLEMENTED,
        "LINUXDO_LOGIN_UNSUPPORTED",
        "LinuxDo login is not yet supported",
    )
}
async fn validate(headers: &HeaderMap, state: &str, flow: &Flow<'_>, code: &str) -> Response {
    if !cookie(headers, STATE)
        .is_some_and(|v| nonce(&v) && bool::from(v.as_bytes().ct_eq(state.as_bytes())))
    {
        return redirect("invalid_state", "invalid oauth state", "");
    }
    let Some(browser) = cookie(headers, "oauth_pending_browser_session").filter(|v| nonce(v))
    else {
        return redirect(
            "missing_browser_session",
            "missing oauth browser session",
            "",
        );
    };
    let pkce = flow.pkce;
    let verifier = if pkce {
        cookie(headers, VERIFIER)
    } else {
        None
    };
    if pkce && !verifier.as_ref().is_some_and(|v| valid_verifier(v)) {
        return redirect("missing_verifier", "missing pkce verifier", "");
    }
    let intent = cookie(headers, INTENT);
    let intent = if intent.as_ref().is_some_and(|v| super::bind_intent(v)) {
        let Some(id) = cookie(headers, TARGET).and_then(|v| signed_id(&v, flow.secret)) else {
            return redirect("invalid_state", "invalid oauth bind target", "");
        };
        LinuxDoFixtureIntent::Bind(id)
    } else {
        // A left-over target is never a login. Only the isolated fixture may
        // exchange a code, and only with the login intent issued by /start.
        if bind_cookie::pairs(headers).any(|(name, _)| name == TARGET) {
            return redirect("invalid_state", "invalid oauth bind target", "");
        }
        if flow.fixture.is_none() || intent.as_ref().is_none_or(|v| v.as_str() != "login") {
            return login_unsupported();
        }
        LinuxDoFixtureIntent::Login
    };
    let Some((mock, callback)) = flow.mock else {
        return failure(
            StatusCode::NOT_IMPLEMENTED,
            "LINUXDO_EXCHANGE_UNSUPPORTED",
            "LinuxDo token exchange is not yet supported",
        );
    };
    match mock
        .exchange(code, verifier.as_ref().map(|v| v.as_str()), callback)
        .await
    {
        Ok(Some(claims)) if flow.fixture.is_some() => {
            pending::issue(flow, headers, intent, &browser, &claims)
                .await
                .unwrap_or_else(|| {
                    let msg = match intent {
                        LinuxDoFixtureIntent::Bind(_) => "failed to continue oauth bind",
                        LinuxDoFixtureIntent::Login => "failed to continue oauth login",
                    };
                    redirect("session_error", msg, "")
                })
        }
        Ok(Some(_)) => failure(
            StatusCode::NOT_IMPLEMENTED,
            "LINUXDO_PENDING_UNSUPPORTED",
            "LinuxDo pending sessions are not yet supported",
        ),
        Err(ExchangeError::UserInfo) => {
            redirect("userinfo_failed", "failed to fetch user info", "")
        }
        Ok(None) => failure(
            StatusCode::NOT_IMPLEMENTED,
            "LINUXDO_USERINFO_UNSUPPORTED",
            "LinuxDo user information is not yet supported",
        ),
        Err(ExchangeError::Busy) => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "service temporarily unavailable",
        ),
        Err(ExchangeError::Failed) => {
            redirect("token_exchange_failed", "failed to exchange oauth code", "")
        }
    }
}
// Keep standard authorization errors recognizable to Vue. Never promote
// arbitrary callback parameters into a user-facing error code. Provider text
// is untrusted and is omitted on signs of credentials or header controls.
fn provider_error(error: &str, description: &str, code: &str, state: &str) -> Response {
    let known = matches!(
        error,
        "invalid_request"
            | "unauthorized_client"
            | "access_denied"
            | "unsupported_response_type"
            | "invalid_scope"
            | "server_error"
            | "temporarily_unavailable"
    );
    if !known {
        return redirect("provider_error", "authorization_failed", "");
    }
    let lower = description.to_ascii_lowercase();
    let unsafe_text = description
        .chars()
        .any(|c| c.is_control() || c == char::REPLACEMENT_CHARACTER)
        || [code, state]
            .iter()
            .any(|s| !s.is_empty() && description.contains(s))
        || [
            "access_token",
            "refresh_token",
            "id_token",
            "client_secret",
            "authorization:",
            "bearer ",
            "code_verifier",
            "code=",
            "state=",
            "cookie:",
        ]
        .iter()
        .any(|s| lower.contains(s));
    redirect(
        "provider_error",
        error,
        if unsafe_text { "" } else { description },
    )
}

async fn handle(request: Request, flow: Flow<'_>) -> Response {
    let secure = flow.secure;
    let (parts, _) = request.into_parts();
    let query = parts.uri.query().unwrap_or_default();
    if query.len() > 16384 {
        return failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "REQUEST_TOO_LARGE",
            "request too large",
        );
    }
    let params = Params::parse(query);
    let error = params.error.as_deref().unwrap_or_default().trim();
    let state = params.state.as_deref().unwrap_or_default().trim();
    let code = params.code.as_deref().unwrap_or_default().trim();
    if !error.is_empty() {
        return provider_error(
            error,
            params.description.as_deref().unwrap_or_default(),
            code,
            state,
        );
    }
    if state.is_empty()
        || code.is_empty()
        || code.len() > 4096
        || code
            .chars()
            .any(|c| c.is_control() || c == char::REPLACEMENT_CHARACTER)
    {
        return redirect("missing_params", "missing code/state", "");
    }
    let mut response = validate(&parts.headers, state, &flow, code).await;
    // Go schedules these six deletions after code/state are present. Attach
    // them before committing the response, including on validation failure.
    for name in [STATE, VERIFIER, "linuxdo_oauth_redirect", INTENT, TARGET] {
        response
            .headers_mut()
            .append(SET_COOKIE, scoped(name, "", PATH, secure));
    }
    response.headers_mut().append(
        SET_COOKIE,
        scoped("oauth_promo_code", "", OAUTH_PATH, secure),
    );
    response
}
pub(crate) async fn callback(State(state): State<Arc<AppState>>, request: Request) -> Response {
    if request.method() != Method::GET {
        return (StatusCode::METHOD_NOT_ALLOWED, [(ALLOW, "GET")]).into_response();
    }
    let (Some(panel), Some(config)) = (&state.panel, &state.config.panel) else {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "CONFIG_NOT_READY",
            "config not loaded",
        );
    };
    let mock = state.linuxdo_mock.as_ref();
    let client = match client(panel, Entry::Callback, mock).await {
        Ok(client) => client,
        Err(error) => return error,
    };
    let provider = &state.config.linuxdo_connect;
    let flow = Flow {
        pkce: provider.use_pkce,
        secret: config.jwt_secret.trim(),
        mock: mock.map(|m| (m, client.callback.as_str())),
        fixture: provider.local_pending_fixture.then_some(&panel.store),
        secure: bind_cookie::secure(&request),
    };
    let mut response = handle(request, flow).await;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}
