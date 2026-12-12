//! Read-only preview and transactional signup grants for registration promo codes.
use super::{
    Identity, LocalStore, RegistrationError, configure_transaction, database_error,
    read_identity_row,
};
use deadpool_postgres::Transaction;
use std::time::Duration;

pub enum PromoStatus {
    Available { id: i64, bonus: f64 },
    NotFound,
    Disabled,
    Expired,
    MaxUsed,
    Invalid,
}

impl LocalStore {
    pub async fn promo_status(&self, code: &str) -> Result<PromoStatus, RegistrationError> {
        self.registration_read(async |tx| lookup(tx, code.trim(), false).await)
            .await
    }
}

// A successful lookup never reserves a use. Lock and check the current row
// in the same transaction as every write, after the signup itself commits.
pub(super) async fn apply(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    code: &str,
    statement_timeout: Duration,
) -> Result<Option<Identity>, RegistrationError> {
    let tx = client.transaction().await.map_err(database_error)?;
    configure_transaction(&tx, statement_timeout).await?;
    let disabled: bool = tx.query_one(
        "SELECT EXISTS(SELECT 1 FROM public.settings WHERE key='promo_code_enabled' AND value='false')",
        &[],
    ).await.map_err(database_error)?.try_get(0).map_err(database_error)?;
    if disabled {
        tx.rollback().await.map_err(database_error)?;
        return Ok(None);
    }
    let PromoStatus::Available { id, .. } = lookup(&tx, code, true).await? else {
        tx.rollback().await.map_err(database_error)?;
        eprintln!("Skipping unavailable signup promo code");
        return Ok(None);
    };
    // Use the original NUMERIC value for all three amounts. The public
    // preview's float conversion must never be used to calculate a balance.
    let claimed = tx
        .execute(
            "INSERT INTO public.promo_code_usages(promo_code_id, user_id, bonus_amount, used_at)
         SELECT id, $2, bonus_amount, clock_timestamp() FROM public.promo_codes WHERE id=$1
         ON CONFLICT (promo_code_id,user_id) DO NOTHING",
            &[&id, &user_id],
        )
        .await
        .map_err(database_error)?;
    if claimed == 0 {
        tx.rollback().await.map_err(database_error)?;
        return Ok(None);
    }
    tx.query_one(
        "UPDATE public.users u SET balance=u.balance+p.bonus_amount,
            total_recharged=u.total_recharged+GREATEST(p.bonus_amount,0), updated_at=clock_timestamp()
         FROM public.promo_codes p WHERE p.id=$1 AND u.id=$2 AND u.deleted_at IS NULL RETURNING u.id",
        &[&id, &user_id],
    ).await.map_err(database_error)?;
    tx.query_one(
        "UPDATE public.promo_codes SET used_count=used_count+1, updated_at=clock_timestamp()
         WHERE id=$1 RETURNING id",
        &[&id],
    )
    .await
    .map_err(database_error)?;
    let updated = read_identity_row(&tx, user_id).await?;
    tx.commit()
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)?;
    Ok(Some(updated))
}

async fn lookup(
    tx: &Transaction<'_>,
    code: &str,
    lock: bool,
) -> Result<PromoStatus, RegistrationError> {
    if code.is_empty() || code.contains('\0') {
        return Ok(PromoStatus::Invalid);
    }
    // The unique constraint is case-sensitive. Ent's Only rejects ambiguous
    // case-insensitive matches. Evaluate expiry after any lock wait.
    let clause = if lock { "FOR UPDATE" } else { "" };
    let sql = format!(
        "WITH matches AS MATERIALIZED (
        SELECT id, bonus_amount, status, expires_at, max_uses, used_count
        FROM public.promo_codes WHERE lower(code)=lower($1) ORDER BY id LIMIT 2 {clause}
    ) SELECT id,bonus_amount::float8,status,COALESCE(expires_at < clock_timestamp(),false),
             max_uses>0 AND used_count>=max_uses FROM matches"
    );
    let rows = tx.query(&sql, &[&code]).await.map_err(database_error)?;
    let row = match rows.as_slice() {
        [] => return Ok(PromoStatus::NotFound),
        [row] => row,
        _ => return Ok(PromoStatus::Invalid),
    };
    let status: &str = row.try_get(2).map_err(database_error)?;
    let bonus: f64 = row.try_get(1).map_err(database_error)?;
    Ok(if row.try_get::<_, bool>(3).map_err(database_error)? {
        PromoStatus::Expired
    } else if status == "disabled" {
        PromoStatus::Disabled
    } else if row.try_get::<_, bool>(4).map_err(database_error)? {
        PromoStatus::MaxUsed
    } else if status != "active" || !bonus.is_finite() {
        PromoStatus::Invalid
    } else {
        PromoStatus::Available {
            id: row.try_get(0).map_err(database_error)?,
            bonus,
        }
    })
}
