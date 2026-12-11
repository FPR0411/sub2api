//! Owner-scoped metadata updates. Usage counters are read from the locked row,
//! and quota consumption is only overwritten for an explicit reset.
use crate::{
    LocalStore, QuarantinedClient, StoreError, database_error,
    key_detail::{KEY_FIELDS, KeyDetail},
};
use std::time::{Duration, SystemTime};

pub struct KeyPatch<'a> {
    pub name: Option<&'a str>,
    pub status: Option<&'a str>,
    pub group_id: Option<i64>,
    pub quota: Option<f64>,
    pub reset_quota: bool,
    pub ip_whitelist: Option<&'a [String]>,
    pub ip_blacklist: Option<&'a [String]>,
    pub rate_limits: [Option<f64>; 3],
    pub reset_rate_usage: bool,
    // None keeps the stored expiry, Some(None) clears it.
    pub expiry: Option<Option<SystemTime>>,
}

#[derive(Debug, thiserror::Error)]
pub enum KeyUpdateError {
    #[error("invalid key update")]
    Invalid,
    #[error("API key not found")]
    Missing,
    #[error("group not found")]
    MissingGroup,
    #[error("group not allowed")]
    GroupDenied,
    #[error("non-standard group binding is not supported in this build")]
    UnsupportedGroup,
    #[error("stored key fields exceed budget")]
    DataLimit,
    #[error("API key update outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    pub async fn update_owned_key(
        &self,
        owner: i64,
        id: i64,
        patch: KeyPatch<'_>,
    ) -> Result<KeyDetail, KeyUpdateError> {
        if patch
            .name
            .is_some_and(|s| s.is_empty() || s.chars().count() > 100 || s.contains('\0'))
            || patch
                .status
                .is_some_and(|s| !matches!(s, "active" | "inactive"))
            || patch
                .quota
                .is_some_and(|n| !n.is_finite() || n < 0.0 || n >= 1_000_000_000_000.0)
            || patch
                .rate_limits
                .into_iter()
                .flatten()
                .any(|n| !n.is_finite() || n < 0.0)
        {
            return Err(KeyUpdateError::Invalid);
        }
        let _admitted = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy)?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| StoreError::AcquireTimeout)?
            .map_err(|_| StoreError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = tokio::time::timeout(
            self.limits.operation_timeout,
            update(
                lease.object.as_mut().expect("owned until drop"),
                owner,
                id,
                patch,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| KeyUpdateError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(result)
    }
}

async fn update(
    client: &mut deadpool_postgres::Object,
    owner: i64,
    id: i64,
    patch: KeyPatch<'_>,
    timeout: Duration,
) -> Result<KeyDetail, KeyUpdateError> {
    let whitelist_json = patch
        .ip_whitelist
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| KeyUpdateError::Invalid)?;
    let blacklist_json = patch
        .ip_blacklist
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| KeyUpdateError::Invalid)?;
    let tx = client.transaction().await.map_err(database_error)?;
    tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", timeout.as_millis())).await.map_err(database_error)?;
    if let Some(group_id) = patch.group_id {
        use crate::key_group::KeyGroupError;
        // Check ownership before checking the group; never reveal group errors
        // for another user's key. The guarded UPDATE rechecks key existence.
        let user = tx.query_opt(r#"SELECT u.restrict_public_groups FROM public.users u
            WHERE u.id=$1 AND u.status='active' AND u.deleted_at IS NULL
              AND EXISTS (SELECT 1 FROM public.api_keys k WHERE k.id=$2 AND k.user_id=u.id AND k.deleted_at IS NULL)
            FOR SHARE OF u"#, &[&owner,&id]).await.map_err(database_error)?.ok_or(KeyUpdateError::Missing)?;
        let restricted: bool = user.try_get(0).map_err(database_error)?;
        crate::key_group::authorize(&tx, owner, group_id, restricted)
            .await
            .map_err(|e| match e {
                KeyGroupError::Missing => KeyUpdateError::MissingGroup,
                KeyGroupError::Denied => KeyUpdateError::GroupDenied,
                KeyGroupError::Unsupported => KeyUpdateError::UnsupportedGroup,
                KeyGroupError::Store(error) => KeyUpdateError::Store(error),
            })?;
    }
    let query = format!(
        r#"
        WITH current_key AS MATERIALIZED (
            SELECT k.id, k.status, k.expires_at, k.group_id, k.ip_whitelist, k.ip_blacklist, u.role
            FROM public.api_keys k JOIN public.users u ON u.id=k.user_id
            WHERE k.id=$2 AND k.user_id=$1 AND k.deleted_at IS NULL AND u.status='active' AND u.deleted_at IS NULL
            FOR UPDATE OF k
        ), patched AS (
            UPDATE public.api_keys k SET
                name=COALESCE($3,k.name),
                group_id=COALESCE($17,k.group_id),
                quota=COALESCE($5::float8::numeric,k.quota),
                quota_used=CASE WHEN $6 THEN 0 ELSE k.quota_used END,
                expires_at=CASE WHEN $7 THEN $8::timestamptz ELSE k.expires_at END,
                status=CASE
                    WHEN COALESCE($4,k.status)='quota_exhausted' AND
                         ($6 OR ($5 IS NOT NULL AND ($5<=0 OR $5::numeric>k.quota_used))) THEN 'active'
                    WHEN COALESCE($4,k.status)='expired' AND $7 AND
                         ($8 IS NULL OR $8>statement_timestamp()) THEN 'active'
                    ELSE COALESCE($4,k.status)
                END,
                ip_whitelist=CASE WHEN $9 THEN COALESCE($10::text::jsonb, '[]'::jsonb) ELSE k.ip_whitelist END,
                ip_blacklist=CASE WHEN $11 THEN COALESCE($12::text::jsonb, '[]'::jsonb) ELSE k.ip_blacklist END,
                rate_limit_5h=COALESCE($13::float8::numeric,k.rate_limit_5h),
                rate_limit_1d=COALESCE($14::float8::numeric,k.rate_limit_1d),
                rate_limit_7d=COALESCE($15::float8::numeric,k.rate_limit_7d),
                usage_5h=CASE WHEN $16 THEN 0 ELSE k.usage_5h END,
                usage_1d=CASE WHEN $16 THEN 0 ELSE k.usage_1d END,
                usage_7d=CASE WHEN $16 THEN 0 ELSE k.usage_7d END,
                window_5h_start=CASE WHEN $16 THEN NULL ELSE k.window_5h_start END,
                window_1d_start=CASE WHEN $16 THEN NULL ELSE k.window_1d_start END,
                window_7d_start=CASE WHEN $16 THEN NULL ELSE k.window_7d_start END,
                updated_at=statement_timestamp()
            FROM current_key c WHERE c.id=k.id
            RETURNING k.*, c.role AS actor_role, (k.status IS DISTINCT FROM c.status OR
                k.expires_at IS DISTINCT FROM c.expires_at OR
                k.group_id IS DISTINCT FROM c.group_id OR
                k.ip_whitelist IS DISTINCT FROM c.ip_whitelist OR
                k.ip_blacklist IS DISTINCT FROM c.ip_blacklist) AS trigger_will_enqueue
        ), parsed AS (
            SELECT key,actor_role,trigger_will_enqueue,
                CASE WHEN COALESCE(octet_length(ip_whitelist::text),0)::bigint + COALESCE(octet_length(ip_blacklist::text),0) <= 65536
                    THEN (SELECT to_jsonb(data)::text FROM (SELECT {KEY_FIELDS}) data) END AS key_json
            FROM patched
        ) SELECT key,actor_role,trigger_will_enqueue,key_json FROM parsed
    "#
    );
    let Some(row) = tx
        .query_opt(
            &query,
            &[
                &owner,
                &id,
                &patch.name,
                &patch.status,
                &patch.quota,
                &patch.reset_quota,
                &patch.expiry.is_some(),
                &patch.expiry.flatten(),
                &patch.ip_whitelist.is_some(),
                &whitelist_json,
                &patch.ip_blacklist.is_some(),
                &blacklist_json,
                &patch.rate_limits[0],
                &patch.rate_limits[1],
                &patch.rate_limits[2],
                &patch.reset_rate_usage,
                &patch.group_id,
            ],
        )
        .await
        .map_err(database_error)?
    else {
        tx.rollback().await.map_err(database_error)?;
        return Err(KeyUpdateError::Missing);
    };
    let json = row
        .try_get::<_, Option<String>>(3)
        .map_err(database_error)?
        .ok_or(KeyUpdateError::DataLimit)?;
    let role: String = row.try_get(1).map_err(database_error)?;
    tx.execute(r#"INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code,extra)
        VALUES($1,$2,'jwt','keys.update','PUT','/api/v1/keys/:id',200,jsonb_build_object('params',jsonb_build_object('id',$3::bigint::text)))"#,
        &[&owner,&role,&id]).await.map_err(database_error)?;
    // Status, expiry, binding and IP changes use the original trigger. Other edits
    // (e.g. quota-only) still enqueue an invalidation without storing plaintext.
    if !row.try_get::<_, bool>(2).map_err(database_error)? {
        let key: &str = row.try_get(0).map_err(database_error)?;
        tx.query_one("SELECT public.enqueue_auth_cache_invalidation($1)", &[&key])
            .await
            .map_err(database_error)?;
    }
    tx.commit()
        .await
        .map_err(|_| KeyUpdateError::OutcomeUnknown)?;
    Ok(KeyDetail {
        json,
        group_json: None,
    })
}
