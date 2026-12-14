//! Management of existing MCP grants. This module cannot issue OAuth credentials.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error, identity::Identity};
use serde_json::Value;

// Go limits active grants to 20, but history includes expired and revoked grants.
// Never truncate history silently, or fetch unbounded client IDs from PostgreSQL.
const MAX_GRANTS: i64 = 1024;
const MAX_PROJECTION_BYTES: i64 = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error("MCP authorization not found")]
    Missing,
    #[error("MCP grant list exceeds resource limit")]
    DataLimit,
    #[error("invalid MCP grant projection")]
    InvalidProjection,
    #[error("MCP operation outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl LocalStore {
    pub async fn user_mcp_grants(
        &self,
        user: &Identity,
        resolved_version: i64,
    ) -> Result<Vec<Value>, McpError> {
        let rows = self
            .mcp_transaction(true, async |tx| {
                tx.query(
                    LIST,
                    &[
                        &user.id,
                        &user.email,
                        &user.password_hash.expose_secret(),
                        &resolved_version,
                        &MAX_GRANTS,
                        &MAX_PROJECTION_BYTES,
                    ],
                )
                .await
                .map_err(database_error)
            })
            .await?;
        rows.iter()
            .map(|row| {
                let raw = row
                    .try_get::<_, Option<&str>>(0)
                    .map_err(database_error)?
                    .ok_or(McpError::DataLimit)?;
                serde_json::from_str(raw).map_err(|_| McpError::InvalidProjection)
            })
            .collect()
    }

    pub async fn revoke_owned_mcp_grant(&self, user: &Identity, id: &str) -> Result<(), McpError> {
        // id is varchar(43); leave it opaque and never match a truncated prefix.
        if id.is_empty() || id.chars().count() > 43 || id.contains('\0') {
            return Err(McpError::Missing);
        }
        let written = self
            .mcp_transaction(false, async |tx| {
                tx.execute(
                    REVOKE,
                    &[
                        &user.id,
                        &user.email,
                        &user.password_hash.expose_secret(),
                        &id,
                    ],
                )
                .await
                .map_err(database_error)
            })
            .await?;
        if written != 1 {
            return Err(McpError::Missing);
        }
        Ok(())
    }

    async fn mcp_transaction<T>(
        &self,
        read_only: bool,
        operation: impl AsyncFnOnce(&deadpool_postgres::Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, McpError> {
        let _admission = self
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
        let client = lease.object.as_mut().expect("owned until drop");
        let result = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = client
                .build_transaction()
                .read_only(read_only)
                .start()
                .await
                .map_err(database_error)?;
            crate::registration::configure_transaction(&tx, self.limits.statement_timeout).await?;
            let result = operation(&tx).await?;
            tx.commit().await.map_err(|_| McpError::OutcomeUnknown)?;
            Ok::<_, McpError>(result)
        })
        .await
        .map_err(|_| McpError::OutcomeUnknown)??;
        lease.clean = true;
        Ok(result)
    }
}

// Expiry and revocation are separate from invalidation in the Vue grant view.
// Retain the nullable fields; never project resource, token_version or user_id.
const LIST: &str = r#"
WITH items AS (
    SELECT g.id,g.client_id,g.client_name,g.scope,g.read_only,g.created_at,g.expires_at,
           g.last_used_at,g.revoked_at,
           (g.token_version<>$4 OR (g.scope='admin' AND u.role<>'admin')) AS invalidated
      FROM public.mcp_oauth_grants g JOIN public.users u ON u.id=g.user_id
     WHERE g.user_id=$1 AND u.email=$2 AND u.password_hash=$3
       AND u.status='active' AND u.deleted_at IS NULL
     ORDER BY g.created_at DESC,g.id LIMIT ($5::bigint+1)
), projected AS MATERIALIZED (
    SELECT created_at,id,
           CASE WHEN count(*) OVER () <= $5
                 AND sum(octet_length(client_id)) OVER () <= $6::bigint
                THEN to_jsonb(items)::text END AS data
      FROM items
)
SELECT CASE WHEN sum(octet_length(data)) OVER () <= $6 THEN data END
  FROM projected ORDER BY created_at DESC,id"#;

// A second successful DELETE keeps the first revocation time. Commit the
// revocation and its audit together; never log the concrete grant ID or body.
const REVOKE: &str = r#"
WITH revoked AS (
    UPDATE public.mcp_oauth_grants g
       SET revoked_at=COALESCE(g.revoked_at,statement_timestamp())
      FROM public.users u
     WHERE g.user_id=$1 AND g.id=$4 AND u.id=g.user_id
       AND u.email=$2 AND u.password_hash=$3 AND u.status='active' AND u.deleted_at IS NULL
    RETURNING g.user_id,u.role
)
INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code)
SELECT user_id,role,'jwt','user.mcp.revoke','DELETE','/api/v1/user/mcp/grants/:id',200
  FROM revoked"#;
