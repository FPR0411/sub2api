//! Shared experimental standard-group binding policy for writes. Callers must
//! lock the active user's row before calling and hold it until commit.
use crate::{StoreError, database_error};

pub(crate) enum KeyGroupError {
    Missing,
    Denied,
    Unsupported,
    Store(StoreError),
}

pub(crate) async fn authorize(
    tx: &deadpool_postgres::Transaction<'_>,
    owner: i64,
    group: i64,
    restrict_public: bool,
) -> Result<(), KeyGroupError> {
    let db = |err| KeyGroupError::Store(database_error(err));
    let row = tx.query_opt("SELECT status, subscription_type, is_exclusive FROM public.groups WHERE id=$1 AND deleted_at IS NULL FOR SHARE", &[&group]).await.map_err(db)?.ok_or(KeyGroupError::Missing)?;
    let kind: &str = row.try_get(1).map_err(db)?;
    let status: &str = row.try_get(0).map_err(db)?;
    if status != "active" {
        return Err(KeyGroupError::Denied);
    }
    if kind != "standard" {
        return Err(KeyGroupError::Unsupported);
    }
    if restrict_public || row.try_get::<_, bool>(2).map_err(db)? {
        // A matching grant must remain present until the binding commits.
        let grant = tx.query_opt("SELECT 1 FROM public.user_allowed_groups WHERE user_id=$1 AND group_id=$2 FOR SHARE", &[&owner,&group]).await.map_err(db)?;
        if grant.is_none() {
            return Err(KeyGroupError::Denied);
        }
    }
    Ok(())
}
