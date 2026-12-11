//! Paginated owner-scoped key reads. Sorting SQL is selected only from fixed options.
use crate::{
    LocalStore, QuarantinedClient, StoreError,
    available_groups::GROUP_FIELDS,
    database_error,
    key_detail::{KEY_FIELDS, KeyDetail, KeyDetailError},
};
use std::time::Duration;
use tokio_postgres::IsolationLevel;

pub const MAX_PAGE_SIZE: i64 = 1000;
const MAX_PAGE_BYTES: i64 = 1024 * 1024;

#[derive(Clone, Copy)]
pub enum KeySort {
    Id,
    Group,
    Name,
    Status,
    ExpiresAt,
    LastUsedAt,
    CreatedAt,
}

pub struct KeyListQuery<'a> {
    pub search: &'a str,
    pub status: &'a str,
    pub group_id: Option<i64>,
    pub sort: KeySort,
    pub ascending: bool,
    pub limit: i64,
    pub offset: i64,
}

pub struct KeyPage {
    pub items: Vec<KeyDetail>,
    pub total: i64,
}

impl LocalStore {
    pub async fn owned_keys(
        &self,
        owner: i64,
        query: KeyListQuery<'_>,
    ) -> Result<KeyPage, KeyDetailError> {
        if !(1..=MAX_PAGE_SIZE).contains(&query.limit)
            || query.offset < 0
            || query.status.len() > 1024
            || query.search.len() > 100
        {
            return Err(KeyDetailError::DataLimit);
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
        let page = tokio::time::timeout(
            self.limits.operation_timeout,
            list(
                lease.object.as_mut().expect("owned until drop"),
                owner,
                query,
                self.limits.statement_timeout,
            ),
        )
        .await
        .map_err(|_| KeyDetailError::Timeout)??;
        lease.clean = true;
        Ok(page)
    }
}

async fn list(
    client: &mut deadpool_postgres::Object,
    owner: i64,
    query: KeyListQuery<'_>,
    timeout: Duration,
) -> Result<KeyPage, KeyDetailError> {
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(database_error)?;
    tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", timeout.as_millis())).await.map_err(database_error)?;
    // Search is a literal case-insensitive substring, not a LIKE pattern.
    const PREDICATE: &str = r"k.user_id=$1 AND k.deleted_at IS NULL
        AND ($2='' OR strpos(lower(k.name),lower($2))>0 OR strpos(lower(k.key),lower($2))>0)
        AND ($3='' OR k.status=$3) AND ($4::bigint IS NULL OR
          CASE WHEN $4=0 THEN k.group_id IS NULL ELSE k.group_id=$4 END)";
    let total: i64 = tx
        .query_one(
            &format!("SELECT count(*) FROM public.api_keys k WHERE {PREDICATE}"),
            &[&owner, &query.search, &query.status, &query.group_id],
        )
        .await
        .map_err(database_error)?
        .try_get(0)
        .map_err(database_error)?;
    if total <= query.offset {
        tx.commit().await.map_err(database_error)?;
        return Ok(KeyPage {
            items: Vec::new(),
            total,
        });
    }
    let field = match query.sort {
        KeySort::Id => "k.id",
        KeySort::Group => "sort_group.name",
        KeySort::Name => "k.name",
        KeySort::Status => "k.status",
        KeySort::ExpiresAt => "k.expires_at",
        KeySort::LastUsedAt => "k.last_used_at",
        KeySort::CreatedAt => "k.created_at",
    };
    let join = if matches!(query.sort, KeySort::Group) {
        "LEFT JOIN public.groups sort_group ON sort_group.id=k.group_id"
    } else {
        ""
    };
    let direction = if query.ascending { "ASC" } else { "DESC" };
    let nulls = if matches!(query.sort, KeySort::Group) {
        "NULLS LAST"
    } else {
        ""
    };
    let ordering = format!("sort_value {direction} {nulls}, id {direction}");
    let stmt = format!(
        r#"
        WITH selected AS MATERIALIZED (
            SELECT k.*, {field} AS sort_value FROM public.api_keys k {join} WHERE {PREDICATE}
            ORDER BY {ordering} LIMIT $5 OFFSET $6
        ), encoded AS MATERIALIZED (
          SELECT k.id, k.sort_value,
            CASE WHEN COALESCE(octet_length(k.ip_whitelist::text),0)::bigint + COALESCE(octet_length(k.ip_blacklist::text),0) <= 65536
                 THEN (SELECT (to_jsonb(key_data) || jsonb_build_object('last_used_ip', recent.ip_address))::text
                       FROM (SELECT {KEY_FIELDS}) key_data) END AS key_json,
            grp.payload AS group_json
          FROM selected k
          LEFT JOIN LATERAL (
            SELECT ul.ip_address FROM public.usage_logs ul
            WHERE ul.api_key_id=k.id AND ul.ip_address IS NOT NULL AND ul.ip_address<>''
            ORDER BY ul.created_at DESC, ul.id DESC LIMIT 1
          ) recent ON true
          LEFT JOIN LATERAL (
            SELECT CASE WHEN octet_length(description)::bigint + COALESCE(octet_length(i18n::text),0)
                       + COALESCE(octet_length(video_model_prices::text),0)
                       + COALESCE(octet_length(reasoning_effort_mappings::text),0) <= 65536
                        THEN to_jsonb(group_data)::text END AS payload,
                   id AS source_group_id
            FROM (SELECT {GROUP_FIELDS} FROM public.groups g WHERE g.id=k.group_id AND g.deleted_at IS NULL) group_data
          ) grp ON true
          WHERE grp.source_group_id IS NULL OR grp.payload IS NOT NULL
        ), size AS (
           SELECT count(key_json) AS complete, sum(octet_length(key_json)::bigint + COALESCE(octet_length(group_json),0)) AS bytes FROM encoded
        )
        SELECT CASE WHEN size.complete=(SELECT count(*) FROM selected) AND size.bytes <= $7::bigint
                    THEN encoded.key_json END,
               CASE WHEN size.complete=(SELECT count(*) FROM selected) AND size.bytes <= $7::bigint
                    THEN encoded.group_json END
        FROM encoded CROSS JOIN size ORDER BY {ordering}"#
    );
    let rows = tx
        .query(
            &stmt,
            &[
                &owner,
                &query.search,
                &query.status,
                &query.group_id,
                &query.limit,
                &query.offset,
                &MAX_PAGE_BYTES,
            ],
        )
        .await
        .map_err(database_error)?;
    if i64::try_from(rows.len()).ok() != Some((total - query.offset).min(query.limit)) {
        return Err(KeyDetailError::DataLimit);
    }
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let json = row
            .try_get::<_, Option<String>>(0)
            .map_err(database_error)?
            .ok_or(KeyDetailError::DataLimit)?;
        let group_json = row.try_get(1).map_err(database_error)?;
        items.push(KeyDetail { json, group_json });
    }
    tx.commit().await.map_err(database_error)?;
    Ok(KeyPage { items, total })
}
