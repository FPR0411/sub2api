//! Commit an authenticated email/password replacement. Delivery is not a reservation.
use super::{
    Identity, LocalStore, ProfileError, QuarantinedClient, StoreError, email_identity_subject,
    ensure_email_identity, first_bind, insert_user_audit, read_error, read_identity_row,
};
use crate::registration::{
    RegistrationError, configure_transaction, existing_inbox, lock_email_keys, registration_inbox,
};
use deadpool_postgres::Transaction;
use tokio::time::timeout;
use tokio_postgres::{IsolationLevel, error::SqlState};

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
        let _slot = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let client = lease.object.as_mut().expect("owned until drop");
        let result = timeout(self.limits.operation_timeout, async {
            let tx = client
                .build_transaction()
                .isolation_level(IsolationLevel::ReadCommitted)
                .start()
                .await
                .map_err(read_error)?;
            configure_transaction(&tx, self.limits.statement_timeout).await?;
            let result = replace(&tx, user, email, password_hash, &self.server_timezone).await;
            if result.is_ok() {
                tx.commit()
                    .await
                    .map_err(|_| ProfileError::OutcomeUnknown)?;
            } else {
                tx.rollback().await.map_err(read_error)?;
            }
            Ok::<_, ProfileError>(result)
        })
        .await
        .map_err(|_| ProfileError::OutcomeUnknown)??;
        lease.clean = true;
        result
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
        None => first_bind::apply(tx, user.id, timezone).await?,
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
