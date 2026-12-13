//! Commit an authenticated email/password replacement. Delivery is not a reservation.
use super::{
    Identity, LocalStore, ProfileError, email_identity_subject, ensure_email_identity, first_bind,
    insert_user_audit, read_error, read_identity_row,
};
use crate::registration::{RegistrationError, existing_inbox, lock_email_keys, registration_inbox};
use deadpool_postgres::Transaction;
use tokio_postgres::error::SqlState;

impl LocalStore {
    /// The caller has already verified mailbox control and, for a replacement,
    /// the current password. Never retry a write whose commit was not confirmed.
    pub async fn bind_email(
        &self,
        user: &Identity,
        email: &str,
        password_hash: &str,
    ) -> Result<Identity, ProfileError> {
        if email.len() > 255
            || email.contains('\0')
            || email_identity_subject(email).as_deref() != Some(email)
            || !email.contains('@')
            || password_hash.is_empty()
            || password_hash.len() > 255
        {
            return Err(ProfileError::DataLimit);
        }
        self.identity_write(async |tx| {
            replace(tx, user, email, password_hash, &self.server_timezone).await
        })
        .await
    }
}

async fn replace(
    tx: &Transaction<'_>,
    user: &Identity,
    email: &str,
    password_hash: &str,
    timezone: &str,
) -> Result<Identity, ProfileError> {
    let inbox = registration_inbox(email);
    lock_email_keys(tx, email, &inbox, None).await?;
    // A new statement sees the previous lock holder's committed change.
    // Exclude only this user, not everyone sharing a legacy inbox alias.
    if existing_inbox(tx, email, &inbox, Some(user.id))
        .await
        .map_err(|error| match error {
            RegistrationError::Store(e) => ProfileError::Store(e),
            _ => ProfileError::DataLimit,
        })?
    {
        return Err(ProfileError::IdentityConflict);
    }
    let updated = tx
        .query_opt(
            "UPDATE public.users SET email=$4,password_hash=$5,updated_at=statement_timestamp()
             WHERE id=$1 AND email=$2 AND password_hash=$3 AND status='active' AND deleted_at IS NULL
             RETURNING role",
            &[
                &user.id,
                &user.email,
                &user.password_hash.expose_secret(),
                &email,
                &password_hash,
            ],
        )
        .await
        .map_err(|error| {
            if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                ProfileError::IdentityConflict
            } else {
                read_error(error)
            }
        })?
        .ok_or(ProfileError::CredentialsChanged)?;
    ensure_email_identity(tx, user.id, email, "auth_service_email_bind").await?;
    match email_identity_subject(&user.email) {
        Some(previous) if previous != email => {
            tx.execute(
                "DELETE FROM public.auth_identities WHERE user_id=$1 AND provider_type='email'
                 AND provider_key='email' AND provider_subject=$2",
                &[&user.id, &previous],
            )
            .await
            .map_err(read_error)?;
        }
        None => first_bind::apply(tx, user.id, timezone, first_bind::Source::Email).await?,
        Some(_) => {}
    }
    let role: &str = updated.try_get(0).map_err(read_error)?;
    insert_user_audit(
        tx,
        user.id,
        role,
        "user.account_bindings.email.create",
        "POST",
        "/api/v1/user/account-bindings/email",
    )
    .await?;
    Ok(read_identity_row(tx, user.id).await?)
}
