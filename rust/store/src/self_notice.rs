//! Authenticated, serialized edits of the Go balance_notify_extra_emails text column.
use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error,
    identity::{Identity, MAX_IDENTITY_FIELD_BYTES},
};
use serde_json::{Value, json};
use tokio::time::timeout;

pub enum NoticeEdit {
    Verify,
    Toggle(bool),
    Remove,
}

#[derive(Debug, thiserror::Error)]
pub enum NoticeError {
    #[error("notification email not found")]
    NotFound,
    #[error("notification address limit reached")]
    TooMany,
    #[error("notification email data invalid or oversized")]
    Invalid,
    #[error("owner no longer active or credentials changed")]
    OwnerChanged,
    #[error(transparent)]
    Store(#[from] StoreError),
}

// Go service/notify_email_entry.go also reads legacy string arrays. Do not
// overwrite corrupted/mixed data or silently infer a positive verification.
fn entries(raw: &str) -> Result<Vec<Value>, NoticeError> {
    let text = raw.trim();
    if matches!(text, "" | "null") {
        return Ok(Vec::new());
    }
    let mut rows: Vec<Value> = serde_json::from_str(text).map_err(|_| NoticeError::Invalid)?;
    if rows.iter().all(|item| item.is_string() || item.is_null()) {
        rows.retain_mut(|item| {
            let email = item.as_str().unwrap_or_default().trim();
            if email.is_empty() {
                return false;
            }
            *item = json!({"email":email,"disabled":false,"verified":false});
            true
        });
    } else {
        for item in &mut rows {
            if !item["email"].is_string() {
                return Err(NoticeError::Invalid);
            }
            for key in ["verified", "disabled"] {
                if item[key].is_null() {
                    item[key] = Value::Bool(false);
                } else if !item[key].is_boolean() {
                    return Err(NoticeError::Invalid);
                }
            }
        }
    }
    Ok(rows)
}

fn change(raw: &str, email: &str, edit: NoticeEdit) -> Result<Option<String>, NoticeError> {
    let mut rows = entries(raw)?;
    let matches = |item: &Value| {
        item["email"]
            .as_str()
            .is_some_and(|stored| stored.eq_ignore_ascii_case(email))
    };
    match (rows.iter().position(matches), edit) {
        (Some(i), NoticeEdit::Verify) => {
            if rows[i]["verified"] == true {
                return Ok(None);
            }
            rows[i]["verified"] = Value::Bool(true);
        }
        (None, NoticeEdit::Verify) if rows.len() >= 3 => return Err(NoticeError::TooMany),
        (None, NoticeEdit::Verify) => {
            rows.push(json!({"email":email,"verified":true,"disabled":false}))
        }
        (Some(i), NoticeEdit::Toggle(disabled)) => rows[i]["disabled"] = Value::Bool(disabled),
        (Some(_), NoticeEdit::Remove) => rows.retain(|item| !matches(item)),
        (None, _) => return Err(NoticeError::NotFound),
    }
    let text = serde_json::to_string(&rows).map_err(|_| NoticeError::Invalid)?;
    if text.len() > MAX_IDENTITY_FIELD_BYTES {
        return Err(NoticeError::Invalid);
    }
    Ok(Some(text))
}

impl LocalStore {
    pub async fn edit_notice_email(
        &self,
        owner: &Identity,
        email: &str,
        edit: NoticeEdit,
    ) -> Result<(), NoticeError> {
        if email.is_empty() || email.len() > 254 || email.contains('\0') {
            return Err(NoticeError::Invalid);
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
            let tx = client.transaction().await.map_err(database_error)?;
            crate::registration::configure_transaction(&tx, self.limits.statement_timeout).await?;
            let result = edit_locked(&tx, owner, email, edit).await;
            if result.is_ok() {
                tx.commit()
                    .await
                    .map_err(|_| StoreError::CommitOutcomeUnknown)?;
            } else {
                tx.rollback().await.map_err(database_error)?;
            }
            Ok::<_, StoreError>(result)
        })
        .await
        .map_err(|_| StoreError::OutcomeUnknown)??;
        lease.clean = true;
        result
    }
}

async fn edit_locked(
    tx: &deadpool_postgres::Transaction<'_>,
    owner: &Identity,
    email: &str,
    edit: NoticeEdit,
) -> Result<(), NoticeError> {
    let row = tx.query_opt(
        "SELECT CASE WHEN octet_length(balance_notify_extra_emails)<=$4 THEN balance_notify_extra_emails END
         FROM public.users WHERE id=$1 AND email=$2 AND password_hash=$3 AND deleted_at IS NULL AND status='active'
         FOR UPDATE",
        &[&owner.id, &owner.email, &owner.password_hash.expose_secret(), &(MAX_IDENTITY_FIELD_BYTES as i32)],
    ).await.map_err(database_error)?.ok_or(NoticeError::OwnerChanged)?;
    let raw = row
        .try_get::<_, Option<&str>>(0)
        .map_err(database_error)?
        .ok_or(NoticeError::Invalid)?;
    if let Some(updated) = change(raw, email, edit)? {
        tx.execute(
            "UPDATE public.users SET balance_notify_extra_emails=$2,updated_at=NOW() WHERE id=$1",
            &[&owner.id, &updated],
        )
        .await
        .map_err(database_error)?;
    }
    Ok(())
}
