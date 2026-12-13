//! Read-only bind-login preflight. Neither a browser nor an account suggestion
//! authorizes a binding, a password login, or a second-factor challenge.
use super::{
    AppState, Panel, bad_request, bounded_body, clock, peer,
    pending_exchange::{outcome, unsupported},
    rate, unavailable, valid_address, valid_email,
};
use crate::panel::{bind_cookie, oauth_logout};
use axum::{
    extract::{Request, State},
    http::{HeaderValue, header::CACHE_CONTROL},
    response::Response,
};
use std::sync::Arc;
use sub2api_store::profile::PendingExchange;
use zeroize::Zeroizing;

// Go decodes field names case-insensitively, ignores unknown fields and
// leaves a previous string unchanged on null. Login has no signup minimum.
struct Credentials;
impl<'de> serde::de::Visitor<'de> for Credentials {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a pending login request")
    }
    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut email = String::new();
        let mut password = Zeroizing::new(String::new());
        while let Some(key) = map.next_key::<String>()? {
            match key.to_ascii_lowercase().as_str() {
                "email" => {
                    if let Some(value) = map.next_value()? {
                        email = value;
                    }
                }
                "password" => {
                    if let Some(value) = map.next_value()? {
                        password = Zeroizing::new(value);
                    }
                }
                "adopt_avatar" | "adopt_display_name" => {
                    map.next_value::<Option<bool>>()?;
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        if password.is_empty() || !valid_email(&email) || !valid_address(&email) {
            return Err(serde::de::Error::custom("invalid pending login fields"));
        }
        Ok(())
    }
}
fn validate(bytes: &[u8]) -> Result<(), Response> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    serde::Deserializer::deserialize_map(&mut json, Credentials)
        .and_then(|()| json.end())
        .map_err(|_| bad_request("Invalid request: invalid pending login fields"))
}

async fn preflight(panel: &Panel, request: Request) -> Result<Response, Response> {
    rate(
        &panel.auth_state,
        "oauth-pending-bind-login",
        &peer(&request),
        10,
        clock()?,
    )?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    // No password work yet. Drop the request bytes before the database wait.
    validate(&bounded_body(body).await?)?;
    let deny = |status| {
        let mut response = outcome(status);
        oauth_logout::clear_pending(&mut response, secure);
        response
    };
    let token = oauth_logout::pending_session(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::NotFound))?;
    let browser = oauth_logout::pending_browser(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::BrowserMismatch))?;
    match panel.store.inspect_pending_browser(&token, &browser).await {
        Ok(PendingExchange::BrowserContext) => Ok(unsupported()),
        Ok(
            reason @ (PendingExchange::NotFound
            | PendingExchange::BrowserMismatch
            | PendingExchange::Expired
            | PendingExchange::Consumed),
        ) => Err(deny(reason)),
        _ => Err(deny(PendingExchange::Unavailable)),
    }
}

pub(crate) async fn bind_login(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let mut response = match state.panel.as_ref() {
        Some(panel) => preflight(panel, request).await.unwrap_or_else(|e| e),
        None => unavailable(),
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[test]
fn bind_login_fields_accept_nullable_decisions_but_not_invalid_known_types() {
    for input in [
        r#"{"EMAIL":"a@example.invalid","email":null,"password":" ","Password":null,"adopt_avatar":null}"#,
        r#"{"email":"a@example.invalid","password":"x","adopt_display_name":true,"adopt_avatar":false,"verify_code":42}"#,
    ] {
        assert!(validate(input.as_bytes()).is_ok());
    }
    for input in [
        r#"{"email":"a@example.invalid","password":"x","PASSWORD":""}"#,
        r#"{"email":"a@example.invalid","password":"x","Adopt_Avatar":0,"adopt_avatar":true}"#,
        r#"{"email":"a@example.invalid","password":"x","adopt_display_name":{}}"#,
        r#"{"email":"a@example.invalid","password":"x"} {}"#,
    ] {
        assert!(validate(input.as_bytes()).is_err());
    }
}
