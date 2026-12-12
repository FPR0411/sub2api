//! Authenticated URL preparation only. No provider, cookie or pending session.
use super::{
    AppState, AuthRequest, SessionAudit, SessionEvent, authenticate_global_request, handler_error,
    user_agent,
};
use crate::{auth_http, profile};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    response::Response,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Deserialize)]
struct Input {
    provider: Option<String>,
    redirect_to: Option<String>,
}

pub(crate) async fn start_identity_binding(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let peer = AuthRequest::from(&request).peer;
    let agent = user_agent(request.headers());
    let response = match auth_http::body::<Input>(request).await {
        Ok(input) => prepare(input),
        Err(response) => response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    // As in the user audit middleware, log all outcomes after authentication.
    // In particular, never copy the nested redirect query into audit storage.
    let event = SessionAudit {
        user_id: auth.user.id,
        email: &auth.user.email,
        role: &auth.user.role,
        event: SessionEvent::IdentityBindingStart {
            status: response.status().as_u16(),
        },
        peer: &peer,
        user_agent: &agent,
    };
    if panel.store.record_session_audit(event).await.is_err() {
        eprintln!("failed to record identity binding start audit");
    }
    response
}

fn prepare(input: Input) -> Response {
    let Some(raw) = input.provider.filter(|p| !p.is_empty()) else {
        return handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid request: Key: 'StartIdentityBindingRequest.Provider' Error:Field validation for 'Provider' failed on the 'required' tag",
        );
    };
    let Some(provider) = profile::third_party_provider(&raw) else {
        return auth_http::failure(
            StatusCode::BAD_REQUEST,
            "IDENTITY_PROVIDER_INVALID",
            "identity provider is invalid",
        );
    };
    let Some(url) =
        profile::bind_start_path(provider, input.redirect_to.as_deref().unwrap_or_default())
    else {
        return auth_http::failure(
            StatusCode::BAD_REQUEST,
            "IDENTITY_REDIRECT_INVALID",
            "identity redirect path is invalid",
        );
    };
    auth_http::success(
        json!({"provider":provider,"authorize_url":url,"method":"GET","use_browser_redirect":true}),
    )
}
