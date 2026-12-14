//! Standard and subscription group binding policy for API key writes. Callers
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
    if kind == "subscription" {
        // Match GetActiveByUserIDAndGroupID: starts_at and standard grants
        // do not participate. Lock the live owner/group row through commit.
        // Evaluate expiry outside the locking CTE so a wait cannot reuse an
        // earlier statement timestamp or a pre-lock projection.
        let live = tx
            .query_opt(
                "WITH entitlement AS MATERIALIZED (
                    SELECT expires_at FROM public.user_subscriptions
                    WHERE user_id=$1 AND group_id=$2 AND deleted_at IS NULL
                      AND status='active' FOR SHARE
                 ) SELECT 1 FROM entitlement WHERE expires_at > clock_timestamp()",
                &[&owner, &group],
            )
            .await
            .map_err(db)?;
        return live.map(|_| ()).ok_or(KeyGroupError::Denied);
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
