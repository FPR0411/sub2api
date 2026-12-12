//! Parse only the two browser credentials needed by logout. Provider cookies
//! are expired by name and path; their values must never be reflected.
use super::bind_cookie;
use axum::{
    http::{
        HeaderMap, HeaderValue,
        header::{COOKIE, SET_COOKIE},
    },
    response::Response,
};
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use std::sync::LazyLock;
use zeroize::Zeroizing;

const SESSION: &str = "oauth_pending_session";
const BROWSER: &str = "oauth_pending_browser_session";
const DECODER: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

// clearOAuthLogoutCookies, in the same order as the Go response. The logout
// URL is outside these paths, so do not require their presence on the request.
const SCOPES: &[(&str, &[&str])] = &[
    ("/api/v1/auth/oauth", &[SESSION, BROWSER, bind_cookie::NAME]),
    (
        "/api/v1/auth/oauth/linuxdo",
        &[
            "linuxdo_oauth_state",
            "linuxdo_oauth_verifier",
            "linuxdo_oauth_redirect",
            "linuxdo_oauth_intent",
            "linuxdo_oauth_bind_user",
        ],
    ),
    (
        "/api/v1/auth/oauth/oidc",
        &[
            "oidc_oauth_state",
            "oidc_oauth_verifier",
            "oidc_oauth_redirect",
            "oidc_oauth_nonce",
            "oidc_oauth_intent",
            "oidc_oauth_bind_user",
        ],
    ),
    (
        "/api/v1/auth/oauth/wechat",
        &[
            "wechat_oauth_state",
            "wechat_oauth_redirect",
            "wechat_oauth_intent",
            "wechat_oauth_mode",
            "wechat_oauth_bind_user",
        ],
    ),
    (
        "/api/v1/auth/oauth/wechat/payment",
        &[
            "wechat_payment_oauth_state",
            "wechat_payment_oauth_redirect",
            "wechat_payment_oauth_context",
            "wechat_payment_oauth_scope",
        ],
    ),
];

fn deletions(secure: bool) -> Vec<HeaderValue> {
    let mut headers = Vec::with_capacity(23);
    let flag = if secure { "; Secure" } else { "" };
    for &(path, names) in SCOPES {
        for name in names {
            let mut header = HeaderValue::from_str(&format!(
                "{name}=; Path={path}; Max-Age=0; HttpOnly{flag}; SameSite=Lax"
            ))
            .expect("static logout cookie");
            header.set_sensitive(true);
            headers.push(header);
        }
    }
    headers
}

pub(crate) fn clear(response: &mut Response, secure: bool) {
    // Only empty, constant deletion headers are shared. Issued JWTs never
    // enter this cache. HeaderValue clones share their immutable bytes.
    static DIRECT: LazyLock<Vec<HeaderValue>> = LazyLock::new(|| deletions(false));
    static SECURE: LazyLock<Vec<HeaderValue>> = LazyLock::new(|| deletions(true));
    let headers = if secure { &SECURE } else { &DIRECT };
    for header in headers.iter() {
        response.headers_mut().append(SET_COOKIE, header.clone());
    }
}

fn decode(raw: &[u8]) -> Option<Zeroizing<String>> {
    let raw = raw
        .strip_prefix(b"\"")
        .and_then(|s| s.strip_suffix(b"\""))
        .unwrap_or(raw);
    if raw.len() > 4096 {
        return None;
    }
    let decoded = Zeroizing::new(String::from_utf8(DECODER.decode(raw).ok()?).ok()?);
    if decoded.trim().is_empty() || decoded.contains('\0') {
        return None;
    }
    Some(decoded)
}

pub(crate) struct Logout {
    pub pair: Option<(Zeroizing<String>, Zeroizing<String>)>,
    pub unsupported: bool,
    pub has_state: bool,
}

pub(crate) fn read(headers: &HeaderMap) -> Logout {
    let (mut session, mut browser) = (None, None);
    let mut unsupported = false;
    let mut has_state = false;
    for value in headers.get_all(COOKIE) {
        for part in value.as_bytes().split(|b| *b == b';') {
            let mut fields = part.trim_ascii().splitn(2, |b| *b == b'=');
            let Some(name) = fields
                .next()
                .and_then(|n| std::str::from_utf8(n.trim_ascii()).ok())
            else {
                continue;
            };
            let Some(raw) = fields.next() else {
                continue;
            };
            // Request.Cookie returns the first match, even across headers.
            match name {
                SESSION => {
                    session.get_or_insert(raw);
                }
                BROWSER => {
                    browser.get_or_insert(raw);
                }
                // These names are not in Go's logout cleanup list. Keep their
                // unsupported status explicit without blocking local revocation.
                "dingtalk_oauth_state"
                | "dingtalk_oauth_redirect"
                | "dingtalk_oauth_intent"
                | "dingtalk_oauth_bind_user"
                | "email_oauth_affiliate"
                | "email_oauth_provider"
                | "email_oauth_redirect"
                | "email_oauth_state"
                | "oauth_promo_code" => unsupported = true,
                _ => {}
            }
            has_state = has_state
                || (name != bind_cookie::NAME
                    && SCOPES.iter().any(|(_, names)| names.contains(&name)));
        }
    }
    let pair = session
        .zip(browser)
        .and_then(|(s, b)| Some((decode(s)?, decode(b)?)));
    Logout {
        pair,
        unsupported,
        has_state,
    }
}
