//! Public user redemptions. The subject lock serializes failure budgets and grants
//! across pools. The code row, not a client-supplied idempotency key, is the
//! one-use authority: a concurrent claimant gets LOCKED or USED, never a replay
//! of the winner's receipt. No registration, administrative or payment bypass.
use crate::{LocalStore, QuarantinedClient, identity::Identity};
use deadpool_postgres::Transaction;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::timeout;

const FAILURE_SCOPE: &str = "panel.redeem.failures.v1";
const MAX_FAILURES: i32 = 30;

#[derive(Debug)]
pub enum RedeemError {
    InvalidSubject,
    RateLimited,
    Locked,
    NotFound,
    Expired,
    Used,
    MissingGroup,
    GroupNotFound,
    NotSubscription,
    SubscriptionNotFound,
    Unsupported(String),
    Unavailable,
}

impl From<tokio_postgres::Error> for RedeemError {
    fn from(_: tokio_postgres::Error) -> Self {
        // Never propagate a database detail containing a code or user fields.
        Self::Unavailable
    }
}

impl LocalStore {
    pub async fn redeem_for_user(&self, user: &Identity, code: &str) -> Result<Value, RedeemError> {
        let _permit = self
            .admission
            .try_acquire()
            .map_err(|_| RedeemError::Unavailable)?;
        let object = timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| RedeemError::Unavailable)?
            .map_err(|_| RedeemError::Unavailable)?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        let result = timeout(self.limits.operation_timeout, async {
            let client = lease.object.as_mut().expect("owned until drop");
            let tx = client.transaction().await?;
            tx.batch_execute(&format!(
                "SET LOCAL search_path=pg_catalog,public; SET LOCAL statement_timeout={};",
                self.limits.statement_timeout.as_millis()
            ))
            .await?;
            let zone = self.server_timezone();
            tx.query_one(
                "SELECT set_config('TimeZone',COALESCE(NULLIF($1,''),'UTC'),true)",
                &[&zone],
            )
            .await?;
            let key = format!("{:x}", Sha256::digest(user.id.to_string().as_bytes()));
            let outcome = attempt(&tx, user, code, &key).await;
            match &outcome {
                Ok(_) => tx.commit().await?,
                Err(RedeemError::NotFound | RedeemError::Expired | RedeemError::Used) => {
                    // These three rejections occur strictly before any grant/claim.
                    record_failure(&tx, &key).await?;
                    tx.commit().await?;
                }
                Err(_) => tx.rollback().await?,
            }
            lease.clean = true;
            outcome
        })
        .await;
        // In particular, don't retry a commit whose result is unknown.
        result.unwrap_or(Err(RedeemError::Unavailable))
    }
}

// One expiring row per failing subject in an isolated namespace. No code, token
// or cleartext identity is persisted. Delete, rather than revive, expired row IDs:
// Go's TTL collector may already have selected that ID for a delayed DELETE.
async fn record_failure(tx: &Transaction<'_>, key: &str) -> Result<(), RedeemError> {
    tx.execute(
        "DELETE FROM public.idempotency_records WHERE scope=$1 AND idempotency_key_hash=$2
         AND expires_at<=statement_timestamp()",
        &[&FAILURE_SCOPE, &key],
    )
    .await?;
    tx.execute(
        "INSERT INTO public.idempotency_records AS r
         (scope,idempotency_key_hash,request_fingerprint,status,response_status,response_body,expires_at)
         VALUES($1,$2,$2,'succeeded',200,'1',statement_timestamp()+interval '10 minutes')
         ON CONFLICT(scope,idempotency_key_hash) DO UPDATE
         SET response_body=(r.response_body::integer+1)::text, updated_at=statement_timestamp()",
        &[&FAILURE_SCOPE, &key],
    ).await?;
    Ok(())
}

async fn attempt(
    tx: &Transaction<'_>,
    user: &Identity,
    code: &str,
    key: &str,
) -> Result<Value, RedeemError> {
    let uid = user.id;
    // Recheck the authenticated identity after reading the bounded request body.
    tx.query_opt(
        "SELECT 1 FROM public.users WHERE id=$1 AND email=$2 AND password_hash=$3 AND role=$4
         AND status='active' AND deleted_at IS NULL FOR NO KEY UPDATE",
        &[
            &uid,
            &user.email,
            &user.password_hash.expose_secret(),
            &user.role,
        ],
    )
    .await?
    .ok_or(RedeemError::InvalidSubject)?;
    if tx
        .query_opt(
            "SELECT 1 FROM public.idempotency_records WHERE scope=$1 AND idempotency_key_hash=$2
         AND expires_at>statement_timestamp() AND COALESCE(response_body::integer,$3)>=$3",
            &[&FAILURE_SCOPE, &key, &MAX_FAILURES],
        )
        .await?
        .is_some()
    {
        return Err(RedeemError::RateLimited);
    }
    let row = tx.query_opt(
        "SELECT id,type,status,
          status='expired' OR (status='unused' AND expires_at IS NOT NULL AND expires_at<=clock_timestamp()),
          group_id,validity_days::integer,value>0,used_by IS NOT NULL OR used_at IS NOT NULL
         FROM public.redeem_codes WHERE code=$1 FOR UPDATE NOWAIT", &[&code],
    ).await.map_err(|err| {
        if err.code() == Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE) {
            RedeemError::Locked
        } else {
            RedeemError::Unavailable
        }
    })?.ok_or(RedeemError::NotFound)?;
    if row.try_get::<_, bool>(3)? {
        return Err(RedeemError::Expired);
    }
    if row.try_get::<_, &str>(2)? != "unused" || row.try_get::<_, bool>(7)? {
        return Err(RedeemError::Used);
    }
    let id: i64 = row.try_get(0)?;
    let kind: &str = row.try_get(1)?;
    let group: Option<i64> = row.try_get(4)?;
    match kind {
        "subscription" if group.is_none() => return Err(RedeemError::MissingGroup),
        "balance" | "concurrency" | "subscription" => {}
        other => return Err(RedeemError::Unsupported(other.to_owned())),
    }
    // Build only Go's user-facing fields. GetByID does not eager-load user/group.
    let claimed = tx.query_opt(
        "UPDATE public.redeem_codes SET status='used',used_by=$2,used_at=clock_timestamp()
         WHERE id=$1 AND status='unused' AND used_by IS NULL AND used_at IS NULL
           AND (expires_at IS NULL OR expires_at>clock_timestamp())
         RETURNING (jsonb_build_object('id',id,'code',code,'type',type,'value',value,
            'status',status,'used_by',used_by,'used_at',used_at,'created_at',created_at,
            'group_id',group_id,'validity_days',validity_days) ||
            CASE WHEN expires_at IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('expires_at',expires_at) END)::text",
        &[&id, &uid],
    ).await?.ok_or(RedeemError::Expired)?;
    let receipt = serde_json::from_str(claimed.try_get::<_, &str>(0)?)
        .map_err(|_| RedeemError::Unavailable)?;
    if kind == "subscription" {
        subscription(
            tx,
            uid,
            group.ok_or(RedeemError::MissingGroup)?,
            row.try_get(5)?,
            code,
        )
        .await?;
    } else {
        // Keep money decimal throughout; only negative adjustments floor at zero.
        let changed = tx.execute(
            "UPDATE public.users u SET
                balance=CASE WHEN c.type<>'balance' THEN u.balance
                  WHEN c.value<0 THEN greatest(u.balance+c.value,0) ELSE u.balance+c.value END,
                total_recharged=CASE WHEN c.type='balance' AND c.value>0
                  THEN u.total_recharged+c.value ELSE u.total_recharged END,
                concurrency=CASE WHEN c.type='concurrency'
                  THEN greatest(u.concurrency+trunc(c.value),0)::integer ELSE u.concurrency END,
                updated_at=clock_timestamp()
             FROM public.redeem_codes c WHERE c.id=$1 AND c.used_by=$2 AND u.id=$2
               AND u.status='active' AND u.deleted_at IS NULL AND c.value::text NOT IN ('NaN','Infinity','-Infinity')",
            &[&id, &uid],
        ).await?;
        if changed != 1 {
            return Err(RedeemError::Unavailable);
        }
        if kind == "balance" && row.try_get::<_, bool>(6)? {
            accrue_rebate(tx, uid, id).await?;
        }
    }
    Ok(receipt)
}

async fn subscription(
    tx: &Transaction<'_>,
    uid: i64,
    group: i64,
    days: i32,
    code: &str,
) -> Result<(), RedeemError> {
    if days < 0 {
        let note = format!("通过兑换码 {code} 退款扣减 {} 天", days.unsigned_abs());
        // Subtract calendar days in the configured time zone, keeping partial days.
        let changed = tx
            .execute(
                "UPDATE public.user_subscriptions SET
               expires_at=greatest(statement_timestamp(),expires_at+make_interval(days=>$3)),
               status=CASE WHEN expires_at+make_interval(days=>$3)<=statement_timestamp()
                           THEN 'expired' ELSE status END,
               notes=concat_ws(chr(10),nullif(notes,''),$4::text),updated_at=statement_timestamp()
             WHERE user_id=$1 AND group_id=$2 AND deleted_at IS NULL",
                &[&uid, &group, &days.max(-36500), &note],
            )
            .await?;
        if changed != 1 {
            return Err(RedeemError::SubscriptionNotFound);
        }
        return Ok(());
    }
    let valid = tx
        .query_opt(
            "SELECT subscription_type='subscription' FROM public.groups
         WHERE id=$1 AND deleted_at IS NULL FOR SHARE",
            &[&group],
        )
        .await?
        .ok_or(RedeemError::GroupNotFound)?;
    if !valid.try_get::<_, bool>(0)? {
        return Err(RedeemError::NotSubscription);
    }
    let days = if days == 0 { 30 } else { days.min(36500) };
    let note = format!("通过兑换码 {code} 兑换");
    // Expired subscriptions start a fresh billing term. Active extensions must
    // not reset usage, and tombstones must not be revived by the upsert.
    let changed = tx.execute(
        "INSERT INTO public.user_subscriptions AS s
            (user_id,group_id,starts_at,expires_at,status,assigned_at,notes)
         VALUES($1,$2,statement_timestamp(),least(statement_timestamp()+make_interval(days=>$3),
             timestamptz '2099-12-31 23:59:59+00'),'active',statement_timestamp(),$4)
         ON CONFLICT(user_id,group_id) WHERE deleted_at IS NULL DO UPDATE SET
            status='active',updated_at=excluded.starts_at,
            notes=concat_ws(chr(10),nullif(s.notes,''),excluded.notes),
            expires_at=least(greatest(s.expires_at,excluded.starts_at)+make_interval(days=>$3),
                              timestamptz '2099-12-31 23:59:59+00'),
            starts_at=CASE WHEN s.expires_at<=excluded.starts_at THEN excluded.starts_at ELSE s.starts_at END,
            daily_window_start=CASE WHEN s.expires_at<=excluded.starts_at THEN date_trunc('day',excluded.starts_at) ELSE s.daily_window_start END,
            weekly_window_start=CASE WHEN s.expires_at<=excluded.starts_at THEN excluded.starts_at ELSE s.weekly_window_start END,
            monthly_window_start=CASE WHEN s.expires_at<=excluded.starts_at THEN excluded.starts_at ELSE s.monthly_window_start END,
            daily_usage_usd=CASE WHEN s.expires_at<=excluded.starts_at THEN 0 ELSE s.daily_usage_usd END,
            weekly_usage_usd=CASE WHEN s.expires_at<=excluded.starts_at THEN 0 ELSE s.weekly_usage_usd END,
            monthly_usage_usd=CASE WHEN s.expires_at<=excluded.starts_at THEN 0 ELSE s.monthly_usage_usd END
         WHERE s.deleted_at IS NULL", &[&uid, &group, &days, &note],
    ).await?;
    if changed != 1 {
        return Err(RedeemError::Unavailable);
    }
    Ok(())
}

// Keep Go's best-effort affiliate credit isolated from the principal, but bind
// successful ledger writes to the same single-use transaction (no retry gap).
async fn accrue_rebate(tx: &Transaction<'_>, uid: i64, id: i64) -> Result<(), RedeemError> {
    tx.batch_execute("SAVEPOINT redeem_rebate").await?;
    let result = tx.execute(
        "WITH cfg AS (
           SELECT max(value) FILTER(WHERE key='affiliate_enabled')='true' AS enabled,
             max(trim(value)) FILTER(WHERE key='affiliate_rebate_rate') AS rate,
             max(trim(value)) FILTER(WHERE key='affiliate_rebate_freeze_hours') AS freeze_hours,
             max(trim(value)) FILTER(WHERE key='affiliate_rebate_duration_days') AS duration,
             max(trim(value)) FILTER(WHERE key='affiliate_rebate_per_invitee_cap') AS cap
           FROM public.settings WHERE key IN ('affiliate_enabled','affiliate_rebate_rate',
             'affiliate_rebate_freeze_hours','affiliate_rebate_duration_days','affiliate_rebate_per_invitee_cap')
             AND octet_length(value)<=64
         ), policy AS (
           SELECT CASE WHEN rate ~ '^[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]{1,3})?$'
                       THEN rate::numeric ELSE 20 END AS rate,
             CASE WHEN freeze_hours ~ '^[+]?[0-9]+$' THEN least(freeze_hours::numeric,720)::int ELSE 0 END AS hours,
             CASE WHEN duration ~ '^[+]?[0-9]+$' THEN least(duration::numeric,3650)::int ELSE 0 END AS days,
             CASE WHEN cap ~ '^[+]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]{1,3})?$'
                       THEN cap::numeric ELSE 0 END AS cap
           FROM cfg WHERE enabled
         ), reward AS (
           SELECT inviter.user_id,p.hours,least(
             round(c.value*greatest(0,least(100,coalesce(inviter.aff_rebate_rate_percent,p.rate)))/100,8),
             CASE WHEN p.cap>0 THEN round(p.cap-(SELECT coalesce(sum(amount),0)
               FROM public.user_affiliate_ledger WHERE user_id=inviter.user_id AND source_user_id=$1
               AND action='accrue'),8) END) AS amount
           FROM policy p JOIN public.redeem_codes c ON c.id=$2 AND c.used_by=$1
           JOIN public.user_affiliates child ON child.user_id=$1
           JOIN public.user_affiliates inviter ON inviter.user_id=child.inviter_id
           WHERE child.inviter_id<>$1 AND (p.days=0 OR child.created_at+make_interval(days=>p.days)>=statement_timestamp())
         ), credited AS (
           UPDATE public.user_affiliates a SET
             aff_quota=a.aff_quota+CASE WHEN r.hours=0 THEN r.amount ELSE 0 END,
             aff_frozen_quota=a.aff_frozen_quota+CASE WHEN r.hours>0 THEN r.amount ELSE 0 END,
             aff_history_quota=a.aff_history_quota+r.amount,updated_at=statement_timestamp()
           FROM reward r WHERE a.user_id=r.user_id AND r.amount>0 RETURNING a.user_id,r.amount,r.hours
         ) INSERT INTO public.user_affiliate_ledger(user_id,action,amount,source_user_id,frozen_until,created_at,updated_at)
           SELECT user_id,'accrue',amount,$1,CASE WHEN hours>0 THEN statement_timestamp()+make_interval(hours=>hours) END,
           statement_timestamp(),statement_timestamp() FROM credited", &[&uid, &id],
    ).await;
    if result.is_err() {
        tx.batch_execute("ROLLBACK TO SAVEPOINT redeem_rebate")
            .await?;
        eprintln!("redeem affiliate accrual failed; principal not affected");
    }
    tx.batch_execute("RELEASE SAVEPOINT redeem_rebate").await?;
    Ok(())
}
