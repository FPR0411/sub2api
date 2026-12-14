//! Self-service affiliate accounting and the read-only redemption ledger view.
use crate::{
    LocalStore, QuarantinedClient, StoreError, available_groups::GROUP_FIELDS, database_error,
};
use deadpool_postgres::Transaction;
use serde_json::{Value, json};
use tokio::time::timeout;
use tokio_postgres::IsolationLevel;

#[derive(Debug, thiserror::Error)]
pub enum AffiliateError {
    #[error("no affiliate quota available to transfer")]
    Empty,
    #[error("user not found")]
    MissingUser,
    #[error("invalid or oversized projection")]
    DataLimit,
    #[error("affiliate operation outcome not confirmed")]
    OutcomeUnknown,
    #[error(transparent)]
    Store(#[from] StoreError),
}

type Result<T> = std::result::Result<T, AffiliateError>;

impl LocalStore {
    // The permit, operation deadline and quarantined client cover the entire
    // transaction. Cancellation or a lost commit reply must never cause replay.
    async fn affiliate_transaction<T>(
        &self,
        read_only: bool,
        op: impl AsyncFnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let _permit = self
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
        let result = timeout(self.limits.operation_timeout, async {
            let client = lease.object.as_mut().expect("owned until drop");
            let isolation = if read_only { IsolationLevel::RepeatableRead } else { IsolationLevel::ReadCommitted };
            let mut tx = client.build_transaction().isolation_level(isolation).read_only(read_only)
                .start().await.map_err(database_error)?;
            tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", self.limits.statement_timeout.as_millis()))
                .await.map_err(database_error)?;
            let result = op(&mut tx).await;
            if result.is_ok() {
                tx.commit().await.map_err(|_| AffiliateError::OutcomeUnknown)?;
            } else {
                tx.rollback().await.map_err(database_error)?;
            }
            Ok::<_, AffiliateError>(result)
        }).await.map_err(|_| AffiliateError::OutcomeUnknown)??;
        lease.clean = true;
        result
    }

    pub async fn affiliate_detail(&self, owner: i64) -> Result<Value> {
        self.affiliate_transaction(false, async move |tx| {
            ensure_profile(tx, owner).await?;
            // Go treats lazy thaw on GET as best effort. Isolate both the
            // ledger markers and the pool movement behind one savepoint.
            let savepoint = tx.transaction().await.map_err(database_error)?;
            if thaw(&savepoint, owner).await.is_ok() {
                savepoint.commit().await.map_err(database_error)?;
            } else {
                savepoint.rollback().await.map_err(database_error)?;
            }
            detail(tx, owner).await
        })
        .await
    }

    /// PostgreSQL renders the two NUMERIC fields directly as JSON numbers;
    /// no money crosses an f64 boundary between claim, credit and response.
    pub async fn transfer_affiliate_quota(&self, owner: i64) -> Result<String> {
        self.affiliate_transaction(false, async move |tx| {
            ensure_profile(tx, owner).await?;
            thaw(tx, owner).await?;
            let row = tx
                .query_opt(TRANSFER, &[&owner])
                .await
                .map_err(database_error)?
                .ok_or(AffiliateError::Empty)?;
            row.try_get(0).map_err(database_error).map_err(Into::into)
        })
        .await
    }

    pub async fn redeem_history(&self, owner: i64, page: Option<(i64, i64)>) -> Result<Value> {
        let (number, size) = page.unwrap_or((1, 25));
        if number < 1 || !(1..=100).contains(&size) {
            return Err(AffiliateError::DataLimit);
        }
        let offset = (number - 1)
            .checked_mul(size)
            .ok_or(AffiliateError::DataLimit)?;
        self.affiliate_transaction(true, async move |tx| {
            let items = history_items(tx, owner, size, offset).await?;
            if page.is_none() {
                return Ok(Value::Array(items));
            }
            let total: i64 = tx
                .query_one(
                    "SELECT count(*) FROM public.redeem_codes WHERE used_by=$1",
                    &[&owner],
                )
                .await
                .map_err(database_error)?
                .try_get(0)
                .map_err(database_error)?;
            let pages = (total.saturating_sub(1).max(0) / size) + 1;
            Ok(json!({"items":items,"page":number,"page_size":size,"total":total,"pages":pages}))
        })
        .await
    }
}

async fn ensure_profile(tx: &Transaction<'_>, owner: i64) -> Result<()> {
    // Serialize self-service on the live owner, including first access when
    // there is no affiliate row yet. Never take a user ID from the HTTP body.
    tx.query_opt("SELECT id FROM public.users WHERE id=$1 AND status='active' AND deleted_at IS NULL FOR NO KEY UPDATE", &[&owner])
        .await.map_err(database_error)?.ok_or(AffiliateError::MissingUser)?;
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    for _ in 0..12 {
        if tx
            .query_opt(
                "SELECT 1 FROM public.user_affiliates WHERE user_id=$1 FOR UPDATE",
                &[&owner],
            )
            .await
            .map_err(database_error)?
            .is_some()
        {
            return Ok(());
        }
        let mut bytes = [0u8; 12];
        getrandom::fill(&mut bytes).map_err(|_| StoreError::Unavailable)?;
        let code: String = bytes
            .into_iter()
            .map(|b| ALPHABET[usize::from(b) % ALPHABET.len()] as char)
            .collect();
        if tx.execute("INSERT INTO public.user_affiliates(user_id,aff_code) VALUES($1,$2) ON CONFLICT DO NOTHING", &[&owner,&code])
            .await.map_err(database_error)? == 1 { return Ok(()); }
    }
    Err(StoreError::Unavailable.into())
}

async fn thaw(tx: &Transaction<'_>, owner: i64) -> Result<()> {
    tx.execute(
        r#"WITH matured AS (
        UPDATE public.user_affiliate_ledger SET frozen_until=NULL, updated_at=now()
        WHERE user_id=$1 AND frozen_until<=now() RETURNING amount
    ), thawed AS (SELECT sum(amount) AS amount FROM matured)
    UPDATE public.user_affiliates a SET aff_quota=a.aff_quota+t.amount,
        aff_frozen_quota=greatest(0,a.aff_frozen_quota-t.amount), updated_at=now()
    FROM thawed t WHERE a.user_id=$1 AND t.amount>0"#,
        &[&owner],
    )
    .await
    .map_err(database_error)?;
    Ok(())
}

// The locked amount is referenced via RETURNING, not by re-reading the
// cleared row. No success if the audit, invalidation or snapshot cannot land.
const TRANSFER: &str = r#"
WITH claimed AS (
    SELECT user_id, aff_quota AS amount FROM public.user_affiliates
    WHERE user_id=$1 AND aff_quota>0 AND aff_quota<'NaN'::numeric FOR UPDATE
), cleared AS (
    UPDATE public.user_affiliates a SET aff_quota=0, updated_at=now()
    FROM claimed c WHERE a.user_id=c.user_id
    RETURNING a.user_id, c.amount, a.aff_quota, a.aff_frozen_quota, a.aff_history_quota
), credited AS (
    UPDATE public.users u SET balance=u.balance+c.amount,
        total_recharged=u.total_recharged+c.amount, updated_at=now()
    FROM cleared c WHERE u.id=c.user_id AND u.deleted_at IS NULL AND u.status='active'
        AND u.balance<'NaN'::numeric AND u.total_recharged<'NaN'::numeric
    RETURNING u.id, u.role, u.balance, c.amount, c.aff_quota, c.aff_frozen_quota, c.aff_history_quota
), ledger AS (
    INSERT INTO public.user_affiliate_ledger(user_id,action,amount,balance_after,
        aff_quota_after,aff_frozen_quota_after,aff_history_quota_after)
    SELECT id,'transfer',amount,balance,aff_quota,aff_frozen_quota,aff_history_quota FROM credited
    RETURNING user_id,amount,balance_after
), audit AS (
    INSERT INTO public.audit_logs(actor_user_id,actor_role,auth_method,action,method,path,status_code)
    SELECT id,role,'jwt','user.aff.transfer.create','POST','/api/v1/user/aff/transfer',200 FROM credited
    RETURNING actor_user_id
), invalidated AS (
    INSERT INTO public.auth_cache_invalidation_outbox(cache_key)
    SELECT encode(sha256(convert_to(k.key,'UTF8')),'hex') FROM public.api_keys k
    JOIN credited c ON c.id=k.user_id WHERE k.deleted_at IS NULL AND k.key<>''
)
SELECT json_build_object('transferred_quota',l.amount,'balance',l.balance_after)::text
FROM ledger l JOIN audit a ON a.actor_user_id=l.user_id
"#;

fn projected(row: &tokio_postgres::Row) -> Result<Value> {
    let raw: Option<String> = row.try_get(0).map_err(database_error)?;
    serde_json::from_str(&raw.ok_or(AffiliateError::DataLimit)?)
        .map_err(|_| AffiliateError::DataLimit)
}

fn masked_email(email: &str) -> String {
    let email = email.trim();
    if email.is_empty() {
        return String::new();
    }
    let Some((local, domain)) = email.split_once('@') else {
        return "***".into();
    };
    let (Some(first), Some(host)) = (local.chars().next(), domain.chars().next()) else {
        return "***".into();
    };
    let tld = match domain.rfind('.') {
        Some(i) if i > 0 && i + 1 < domain.len() => &domain[i..],
        _ => "",
    };
    format!("{first}***@{host}***{tld}")
}

async fn detail(tx: &Transaction<'_>, owner: i64) -> Result<Value> {
    let row = tx.query_one(r#"
        SELECT jsonb_strip_nulls(jsonb_build_object(
            'user_id',user_id,'aff_code',aff_code,'inviter_id',inviter_id,'aff_count',aff_count,
            'aff_quota',aff_quota,'aff_frozen_quota',aff_frozen_quota,'aff_history_quota',aff_history_quota
        ))::text, aff_rebate_rate_percent::float8,
        (SELECT value FROM public.settings WHERE key='affiliate_rebate_rate' AND octet_length(value)<=128)
        FROM public.user_affiliates WHERE user_id=$1
    "#, &[&owner]).await.map_err(database_error)?;
    let mut data = projected(&row)?;
    let custom: Option<f64> = row.try_get(1).map_err(database_error)?;
    let global: Option<String> = row.try_get(2).map_err(database_error)?;
    let rate = custom
        .filter(|x| x.is_finite())
        .or_else(|| global?.trim().parse::<f64>().ok().filter(|x| x.is_finite()))
        .unwrap_or(20.0)
        .clamp(0.0, 100.0);
    data["effective_rebate_rate_percent"] = json!(rate);
    let rows = tx.query(r#"
        WITH children AS (
            SELECT user_id,created_at FROM public.user_affiliates
            WHERE inviter_id=$1 ORDER BY created_at DESC,user_id DESC LIMIT 100
        )
        SELECT CASE WHEN coalesce(octet_length(u.email),0)+coalesce(octet_length(u.username),0)<=2048
            THEN json_build_object('user_id',c.user_id,'email',coalesce(u.email,''),
                'username',coalesce(u.username,''),'created_at',c.created_at,
                'total_rebate',coalesce((SELECT sum(l.amount) FROM public.user_affiliate_ledger l
                   WHERE l.user_id=$1 AND l.source_user_id=c.user_id AND l.action='accrue'),0))::text END
        FROM children c LEFT JOIN public.users u ON u.id=c.user_id
        ORDER BY c.created_at DESC,c.user_id DESC
    "#, &[&owner]).await.map_err(database_error)?;
    let mut invitees = Vec::with_capacity(rows.len());
    for row in rows {
        let mut entry = projected(&row)?;
        entry["email"] = Value::String(masked_email(entry["email"].as_str().unwrap_or_default()));
        invitees.push(entry);
    }
    data["invitees"] = Value::Array(invitees);
    Ok(data)
}

async fn history_items(
    tx: &Transaction<'_>,
    owner: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<Value>> {
    // Limit before joining group metadata. Only the two manual adjustment
    // types expose notes. A limit violation rejects the whole response.
    let sql = format!(
        r#"
        WITH selected AS (
            SELECT id, code, type, value,
                CASE WHEN status='unused' AND expires_at<=now() THEN 'expired' ELSE status END AS status,
                used_by, used_at, created_at, expires_at, group_id, validity_days,
                CASE WHEN type IN ('admin_balance','admin_concurrency') THEN nullif(notes,'') END AS notes
            FROM public.redeem_codes WHERE used_by=$1
            ORDER BY used_at DESC,id DESC LIMIT $2 OFFSET $3
        ), projected AS MATERIALIZED (
            SELECT s.id, s.used_at,
                CASE WHEN coalesce(octet_length(s.notes)::bigint,0)
                    + coalesce(octet_length(gr.description),0) + coalesce(octet_length(gr.i18n::text),0)
                    + coalesce(octet_length(gr.video_model_prices::text),0)
                    + coalesce(octet_length(gr.reasoning_effort_mappings::text),0) <= 65536
                THEN (to_jsonb(s) || jsonb_build_object('group',to_jsonb(gr)))::text END AS data
            FROM selected s LEFT JOIN LATERAL (
                SELECT {GROUP_FIELDS} FROM public.groups g WHERE g.id=s.group_id AND g.deleted_at IS NULL
            ) gr ON true
        )
        SELECT CASE WHEN sum(octet_length(data)) OVER () <= 1048576 THEN data END
        FROM projected ORDER BY used_at DESC,id DESC
    "#
    );
    let rows = tx
        .query(&sql, &[&owner, &limit, &offset])
        .await
        .map_err(database_error)?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let mut item = projected(&row)?;
        let fields = item.as_object_mut().ok_or(AffiliateError::DataLimit)?;
        for key in ["notes", "expires_at", "group"] {
            if fields.get(key).is_some_and(Value::is_null) {
                fields.remove(key);
            }
        }
        items.push(item);
    }
    Ok(items)
}
