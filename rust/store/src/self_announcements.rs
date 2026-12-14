//! User announcements: one visibility predicate for listing and recording reads.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use serde_json::Value;
use tokio_postgres::Row;

const MAX_CONTENT_BYTES: i64 = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AnnouncementError {
    #[error("announcement not found")]
    NotFound,
    #[error("announcement list exceeds resource limit")]
    DataLimit,
    #[error("invalid announcement projection")]
    InvalidProjection,
    #[error("announcement operation timed out")]
    Timeout,
    #[error(transparent)]
    Store(#[from] StoreError),
}

enum Action {
    List { unread_only: bool },
    MarkRead { id: i64 },
}

impl LocalStore {
    pub async fn user_announcements(
        &self,
        user_id: i64,
        unread_only: bool,
    ) -> Result<Vec<Value>, AnnouncementError> {
        let rows = self
            .announcement_query(user_id, Action::List { unread_only })
            .await?;
        rows.iter()
            .map(|row| {
                let raw = row
                    .try_get::<_, Option<&str>>(0)
                    .map_err(database_error)?
                    .ok_or(AnnouncementError::DataLimit)?;
                serde_json::from_str(raw).map_err(|_| AnnouncementError::InvalidProjection)
            })
            .collect()
    }

    pub async fn mark_announcement_read(
        &self,
        user_id: i64,
        id: i64,
    ) -> Result<(), AnnouncementError> {
        let rows = self
            .announcement_query(user_id, Action::MarkRead { id })
            .await?;
        if rows.is_empty() {
            return Err(AnnouncementError::NotFound);
        }
        Ok(())
    }

    async fn announcement_query(
        &self,
        user_id: i64,
        action: Action,
    ) -> Result<Vec<Row>, AnnouncementError> {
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
        let rows = tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = lease
                .object
                .as_mut()
                .expect("owned until drop")
                .build_transaction()
                .read_only(matches!(action, Action::List { .. }))
                .start()
                .await
                .map_err(database_error)?;
            tx.batch_execute(&format!(
                "SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; \
                 SET LOCAL statement_timeout={};",
                self.limits.statement_timeout.as_millis()
            ))
            .await
            .map_err(database_error)?;
            let rows = match action {
                Action::List { unread_only } => {
                    tx.query(
                        &format!("{VISIBLE} {LIST}"),
                        &[&user_id, &None::<i64>, &unread_only, &MAX_CONTENT_BYTES],
                    )
                    .await
                }
                Action::MarkRead { id } => {
                    tx.query(&format!("{VISIBLE} {MARK_READ}"), &[&user_id, &id])
                        .await
                }
            }
            .map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            Ok::<_, StoreError>(rows)
        })
        .await
        .map_err(|_| AnnouncementError::Timeout)??;
        lease.clean = true;
        Ok(rows)
    }
}

// Go ListActive caps *before* targeting and unread filtering. MarkRead instead
// looks up the requested ID directly, including IDs outside the newest 200.
// ListActiveByUserID checks subscription expiry and status, not starts_at.
// Empty any_of is public; an empty all_of never matches. A zero threshold is
// omitted by Go's `value,omitempty` and must still compare as zero.
const VISIBLE: &str = r#"
WITH candidates AS (
    SELECT id, targeting
    FROM public.announcements
    WHERE status='active' AND ($2::bigint IS NULL OR id=$2)
      AND (starts_at IS NULL OR starts_at<=statement_timestamp())
      AND (ends_at IS NULL OR ends_at>statement_timestamp())
    ORDER BY id DESC LIMIT 200
), visible AS (
    SELECT a.id FROM candidates a
    JOIN public.users u ON u.id=$1 AND u.deleted_at IS NULL
    WHERE jsonb_typeof(a.targeting)='object' AND (
        NOT (a.targeting ? 'any_of') OR a.targeting->'any_of'='[]'::jsonb OR EXISTS (
            SELECT 1 FROM jsonb_array_elements(a.targeting->'any_of') AS g(rule)
            WHERE jsonb_array_length(rule->'all_of')>0 AND NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements(rule->'all_of') AS c(cond)
                WHERE (CASE cond->>'type'
                    WHEN 'subscription' THEN cond->>'operator'='in' AND EXISTS (
                        SELECT 1 FROM public.user_subscriptions s
                        WHERE s.user_id=u.id AND s.deleted_at IS NULL
                          AND s.status='active' AND s.expires_at>statement_timestamp()
                          AND cond->'group_ids' @> jsonb_build_array(s.group_id)
                    )
                    WHEN 'balance' THEN CASE cond->>'operator'
                        WHEN 'gt'  THEN u.balance::float8 >  COALESCE((cond->>'value')::float8,0)
                        WHEN 'gte' THEN u.balance::float8 >= COALESCE((cond->>'value')::float8,0)
                        WHEN 'lt'  THEN u.balance::float8 <  COALESCE((cond->>'value')::float8,0)
                        WHEN 'lte' THEN u.balance::float8 <= COALESCE((cond->>'value')::float8,0)
                        WHEN 'eq'  THEN u.balance::float8 =  COALESCE((cond->>'value')::float8,0)
                    END
                END) IS NOT TRUE
            )
        )
    )
)"#;

// Bound the unbounded text before building any JSON. Do not return a partial
// list on overflow. The other fields are schema-bounded or fixed-width.
const LIST: &str = r#"
, items AS (
    SELECT a.id, a.title, a.content, a.notify_mode, a.starts_at, a.ends_at,
           r.read_at, a.created_at, a.updated_at
    FROM visible v JOIN public.announcements a ON a.id=v.id
    LEFT JOIN public.announcement_reads r ON r.announcement_id=a.id AND r.user_id=$1
    WHERE NOT $3::boolean OR r.read_at IS NULL
)
SELECT CASE WHEN sum(octet_length(content)) OVER () <= $4::bigint
            THEN jsonb_strip_nulls(to_jsonb(items))::text END
FROM items ORDER BY (read_at IS NOT NULL), id DESC"#;

// The write and its authorization use one statement snapshot. Return the
// visible ID, not the inserted ID: a duplicate must also succeed without
// changing the first read_at, even under concurrent requests.
const MARK_READ: &str = r#"
, recorded AS (
    INSERT INTO public.announcement_reads(announcement_id,user_id,read_at)
    SELECT id,$1,statement_timestamp() FROM visible
    ON CONFLICT (announcement_id,user_id) DO NOTHING
)
SELECT id FROM visible"#;
