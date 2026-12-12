//! Mailbox proof is single-use, including when a later policy or password check fails.
use super::{
    Identity, Panel, RegistrationError, Request, Response, StatusCode, bad_request, body,
    check_binding_ownership, check_binding_policy, check_reserved_email, clock, email_error,
    failure, registration_error, registration_settings, unavailable, valid_address, valid_email,
};
use serde::Deserialize;
use sub2api_auth::password::{MAX_GENERATION_BYTES, PasswordError};
use sub2api_store::profile::{ProfileError, email_identity_subject};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct BindInput {
    email: String,
    verify_code: String,
    password: String,
}

pub(crate) async fn bind(
    panel: &Panel,
    user: &Identity,
    request: Request,
) -> Result<Identity, Response> {
    let input: BindInput = body(request).await?;
    let password = Zeroizing::new(input.password);
    let code = Zeroizing::new(input.verify_code);
    if !valid_email(&input.email)
        || !valid_address(&input.email)
        || password.is_empty()
        || code.is_empty()
    {
        return Err(bad_request(
            "Invalid request: email, verify_code and password are required",
        ));
    }
    let email = input.email.to_ascii_lowercase();
    check_reserved_email(&email)?;
    if password.trim().is_empty() {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "PASSWORD_REQUIRED",
            "password is required",
        ));
    }
    if code.trim().is_empty() {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "EMAIL_VERIFY_REQUIRED",
            "email verification is required",
        ));
    }
    panel
        .email_verification
        .verify_mailbox(&email, code.trim(), clock()?)
        .map_err(email_error)?;
    check_binding_policy(&registration_settings(panel)?, &email).await?;
    if email_identity_subject(&user.email).is_none() {
        // Go tests the byte length on first setup, not the character count.
        if password.len() < 6 {
            return Err(failure(
                StatusCode::BAD_REQUEST,
                "PASSWORD_TOO_SHORT",
                "password must be at least 6 characters",
            ));
        }
    } else {
        match panel
            .passwords
            .verify(password.as_bytes(), user.password_hash.expose_secret())
            .await
        {
            Ok(true) => {}
            Ok(false) | Err(PasswordError::MalformedHash | PasswordError::InputTooLong) => {
                return Err(failure(
                    StatusCode::BAD_REQUEST,
                    "PASSWORD_INCORRECT",
                    "current password is incorrect",
                ));
            }
            Err(_) => return Err(unavailable()),
        }
    }
    check_binding_ownership(panel, user, &email).await?;
    if password.len() > MAX_GENERATION_BYTES {
        return Err(bad_request("Invalid request: password is too long"));
    }
    let hash = panel
        .passwords
        .hash(password.as_bytes())
        .await
        .map_err(|_| unavailable())?;
    panel
        .store
        .bind_email(user, &email, hash.expose_hash())
        .await
        .map_err(|e| match e {
            ProfileError::IdentityConflict => registration_error(RegistrationError::ExistingEmail),
            ProfileError::CredentialsChanged => crate::panel::error(
                StatusCode::UNAUTHORIZED,
                "TOKEN_REVOKED",
                "Token has been revoked (password changed)",
            ),
            ProfileError::OutcomeUnknown => failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                "email binding outcome not confirmed",
            ),
            _ => unavailable(),
        })
}
