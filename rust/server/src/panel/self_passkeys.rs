//! Manage existing passkeys only. The Go deployment gate applies to management;
//! the separate database sign-in switch applies only to registration and login.
use super::*;
use crate::auth_http::{body, failure, success};
use axum::{
    Router,
    http::Method,
    routing::{get, patch},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sub2api_auth::password::PasswordError;
use sub2api_store::self_passkeys::{PasskeyChange, PasskeyError};
use zeroize::Zeroizing;

pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    router
        .route("/api/v1/user/passkeys", get(list))
        .route("/api/v1/user/passkeys/{id}", patch(mutate).delete(mutate))
}

fn enabled_panel(state: &AppState) -> Result<&Panel, Response> {
    if !state
        .config
        .panel
        .as_ref()
        .is_some_and(|p| p.webauthn_enabled)
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "PASSKEY_DISABLED",
            "passkey authentication is not enabled",
        ));
    }
    Ok(state.panel.as_ref().expect("authentication requires panel"))
}

fn unavailable() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "SERVICE_UNAVAILABLE",
        "service temporarily unavailable",
    )
}

fn store_error(err: PasskeyError) -> Response {
    match err {
        PasskeyError::Missing => failure(
            StatusCode::NOT_FOUND,
            "PASSKEY_NOT_FOUND",
            "passkey not found",
        ),
        PasskeyError::StaleIdentity => error(
            StatusCode::UNAUTHORIZED,
            "TOKEN_REVOKED",
            "Token has been revoked (password changed)",
        ),
        _ => unavailable(),
    }
}

async fn list(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = match enabled_panel(&state) {
        Ok(panel) => panel,
        Err(response) => return response,
    };
    let rows = match panel.store.owned_passkeys(auth.user.id).await {
        Ok(rows) => rows,
        Err(err) => return store_error(err),
    };
    let mut summaries = Vec::with_capacity(rows.len());
    for row in rows {
        let mut item = json!({
            "id": row.id,
            "name": row.name,
            "created_at": row.created_at,
            "backup": row.backup,
        });
        if let Some(last_used) = row.last_used_at {
            item["last_used_at"] = Value::String(last_used);
        }
        summaries.push(item);
    }
    success(Value::Array(summaries))
}

#[derive(Deserialize)]
struct RenameRequest {
    name: String,
}

#[derive(Deserialize)]
struct DeleteRequest {
    password: String,
}

async fn mutate(
    State(state): State<Arc<AppState>>,
    target: Result<Path<i64>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let id = match target {
        Ok(Path(id)) if id > 0 => id,
        _ => return handler_error(StatusCode::BAD_REQUEST, 400, "Invalid passkey ID"),
    };
    // Go validates the rename body before the service-level deployment check.
    let rename = request.method() == Method::PATCH;
    let name;
    let panel;
    let change = if rename {
        let input = match body::<RenameRequest>(request).await {
            Ok(input) if !input.name.trim().is_empty() => input,
            Err(response) if response.status() == StatusCode::PAYLOAD_TOO_LARGE => return response,
            _ => return handler_error(StatusCode::BAD_REQUEST, 400, "Passkey name is required"),
        };
        name = input.name.trim().chars().take(100).collect::<String>();
        panel = match enabled_panel(&state) {
            Ok(panel) => panel,
            Err(response) => return response,
        };
        PasskeyChange::Rename(&name)
    } else {
        panel = match enabled_panel(&state) {
            Ok(panel) => panel,
            Err(response) => return response,
        };
        // service/passkey.go: verifyPasskeyPassword is unconditional. A TOTP
        // challenge, email code, or previous step-up cannot replace it.
        let password = match body::<DeleteRequest>(request).await {
            Ok(input) if !input.password.is_empty() => Zeroizing::new(input.password),
            Err(response) if response.status() == StatusCode::PAYLOAD_TOO_LARGE => return response,
            _ => {
                return failure(
                    StatusCode::BAD_REQUEST,
                    "PASSWORD_REQUIRED",
                    "password is required",
                );
            }
        };
        match panel
            .passwords
            .verify(password.as_bytes(), auth.user.password_hash.expose_secret())
            .await
        {
            Ok(true) => (),
            Ok(false) | Err(PasswordError::MalformedHash | PasswordError::InputTooLong) => {
                return failure(
                    StatusCode::BAD_REQUEST,
                    "PASSWORD_INCORRECT",
                    "current password is incorrect",
                );
            }
            Err(_) => return unavailable(),
        }
        PasskeyChange::Delete
    };
    match panel
        .store
        .change_owned_passkey(&auth.user, id, change)
        .await
    {
        Ok(()) => success(json!({"success":true})),
        Err(err) => store_error(err),
    }
}
