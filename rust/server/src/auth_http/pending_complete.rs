//! Provider-specific registration forms and existing chooser status. Reading a
//! browser-bound pending row never grants authority to create an account.
use super::*;
use crate::panel::{bind_cookie, oauth_logout};
use axum::{
    Router,
    http::{HeaderValue, header::CACHE_CONTROL},
    routing::post,
};
use pending_exchange::{outcome, projection, unsupported};
use sub2api_store::profile::PendingExchange;
use zeroize::Zeroizing;

pub(crate) fn routes(mut router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    for provider in ["github", "google", "linuxdo", "wechat", "oidc", "dingtalk"] {
        router = router.route(
            &format!("/api/v1/auth/oauth/{provider}/complete-registration"),
            post(
                move |State(state): State<Arc<AppState>>, request: Request| async move {
                    let mut response = complete(&state, request, provider)
                        .await
                        .unwrap_or_else(|e| e);
                    response
                        .headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    response
                },
            ),
        );
    }
    router
}

// Go validates every occurrence of a recognized field, case-insensitively.
// Keep only the length of the required field through the end of parsing.
struct Form {
    email: bool,
}
impl<'de> serde::de::Visitor<'de> for Form {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an OAuth completion form")
    }
    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut valid = false;
        while let Some(key) = map.next_key::<String>()? {
            match key.to_ascii_lowercase().as_str() {
                "password" if self.email => {
                    if let Some(value) = map.next_value::<Option<String>>()? {
                        valid = Zeroizing::new(value).chars().take(6).count() >= 6;
                    }
                }
                "invitation_code" => {
                    if let Some(value) = map.next_value::<Option<String>>()? {
                        let value = Zeroizing::new(value);
                        if !self.email {
                            valid = !value.is_empty();
                        }
                    }
                }
                "aff_code" => {
                    drop(Zeroizing::new(map.next_value::<Option<String>>()?));
                }
                "adopt_avatar" | "adopt_display_name" if !self.email => {
                    map.next_value::<Option<bool>>()?;
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        if valid {
            Ok(())
        } else {
            Err(serde::de::Error::custom("missing required field"))
        }
    }
}

fn validate(bytes: &[u8], email: bool) -> Result<(), Response> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    serde::Deserializer::deserialize_map(&mut json, Form { email })
        .and_then(|()| json.end())
        .map_err(|_| if email {
            bad_request("Invalid request: invalid OAuth registration fields")
        } else {
            (StatusCode::BAD_REQUEST, Json(json!({"error":"INVALID_REQUEST", "message":"invalid OAuth registration fields"}))).into_response()
        })
}

pub(super) fn normalized_status(mut fields: Value) -> Option<Value> {
    let values = fields.as_object()?;
    for (key, value) in values {
        let valid = match key.as_str() {
            "redirect" => value
                .as_str()
                .is_some_and(|s| s.len() <= 2048 && projection(s, "", "").is_some()),
            "email"
            | "resolved_email"
            | "existing_account_email"
            | "choice_reason"
            | "step"
            | "suggested_display_name"
            | "suggested_avatar_url" => value
                .as_str()
                .is_some_and(|s| s.len() <= 320 && !s.chars().any(char::is_control)),
            "error" => value
                .as_str()
                .is_some_and(|s| s.len() <= 320 && !s.chars().any(char::is_control)),
            "requires_email_completion" => value.is_boolean(),
            "adoption_required"
            | "create_account_allowed"
            | "email_binding_required"
            | "force_email_on_signup"
            | "existing_account_bindable" => value.is_boolean(),
            _ => false,
        };
        if !valid {
            return None;
        }
    }
    let step = fields
        .get("step")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    let invitation = fields
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("invitation_required"));
    if step.is_none() {
        return (invitation || fields.get("requires_email_completion") == Some(&Value::Bool(true)))
            .then_some(fields);
    }
    match step.as_deref().unwrap_or_default() {
        "choice"
        | "choose_account_action"
        | "choose_account"
        | "choose"
        | "email_required"
        | "choose_account_action_required" => {
            fields["step"] = "choose_account_action_required".into();
            fields["adoption_required"] = true.into();
        }
        "create_account_required" | "invitation_required" => {
            if fields.get("adoption_required").is_none()
                && fields.get("email_binding_required").is_some()
            {
                fields["adoption_required"] = true.into();
            }
        }
        "email_completion" | "bind_login_required" => {}
        _ => return None,
    }
    Some(fields)
}

fn status(fields: Value, provider: &str) -> Option<Response> {
    let mut fields = normalized_status(fields)?;
    fields["auth_result"] = "pending_session".into();
    fields["provider"] = provider.into();
    fields["intent"] = "login".into();
    Some(Json(fields).into_response())
}

async fn complete(
    state: &AppState,
    request: Request,
    provider: &str,
) -> Result<Response, Response> {
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    rate(
        &panel.auth_state,
        &format!("oauth-{provider}-complete"),
        &peer(&request),
        10,
        clock()?,
    )?;
    let secure = bind_cookie::secure(&request);
    let (parts, body) = request.into_parts();
    let email = matches!(provider, "github" | "google");
    validate(&bounded_body(body).await?, email)?;
    let deny = |reason| {
        let mut reply = outcome(reason);
        oauth_logout::clear_pending(&mut reply, secure);
        reply
    };
    let token = oauth_logout::pending_session(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::NotFound))?;
    let browser = oauth_logout::pending_browser(&parts.headers)
        .ok_or_else(|| deny(PendingExchange::BrowserMismatch))?;
    let inspect = async || {
        panel
            .store
            .inspect_provider_completion(&token, &browser, provider)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(|| bad_request("Pending oauth session provider mismatch"))
    };
    let mut context = inspect().await?;
    if !email
        && let PendingExchange::RegistrationStatus(fields) = &context
        && fields
            .get("step")
            .is_none_or(|step| step.as_str().is_some_and(|s| s.trim().is_empty()))
    {
        panel
            .store
            .advance_registration_choice(&token, &browser, provider)
            .await
            .map_err(|_| unavailable())?;
        context = inspect().await?;
    }
    match context {
        PendingExchange::RegistrationStatus(fields) => {
            if !email && let Some(reply) = status(fields, provider) {
                return Ok(reply);
            }
            if enabled(&settings(panel).await?, "backend_mode_enabled") {
                return Err(outcome(PendingExchange::LoginAdminOnly));
            }
            Err(unsupported())
        }
        PendingExchange::InvalidRegistration | PendingExchange::Unsupported => {
            Err(outcome(context))
        }
        other => Err(deny(other)),
    }
}
