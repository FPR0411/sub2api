//! Registration creates the affiliate profile even if the referral feature is off.
//! No rebate or ledger entry is due for a signup.
use super::{RegistrationError, configure_transaction, database_error};
use deadpool_postgres::Object;
use std::time::Duration;

const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const MAX_ATTEMPTS: usize = 12;

fn generate_code() -> Result<String, RegistrationError> {
    let mut random = [0_u8; 12];
    getrandom::fill(&mut random).map_err(|_| RegistrationError::AffiliateCodeUnavailable)?;
    Ok(random
        .into_iter()
        .map(|b| char::from(ALPHABET[usize::from(b) % ALPHABET.len()]))
        .collect())
}

pub(super) fn normalize(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if !(4..=32).contains(&raw.chars().take(33).count()) {
        return None;
    }
    let mut code = String::with_capacity(32);
    for c in raw.chars() {
        // Go applies simple uppercasing before validating the ASCII alphabet.
        // An expanding mapping (e.g. sharp s to SS) must not become a valid code.
        let mut upper = c.to_uppercase();
        let ch = upper.next()?;
        if upper.next().is_some() || !matches!(ch, 'A'..='Z' | '0'..='9' | '_' | '-') {
            return None;
        }
        code.push(ch);
    }
    Some(code)
}

pub(super) async fn initialize(
    client: &mut Object,
    user_id: i64,
    timeout: Duration,
) -> Result<(), RegistrationError> {
    let tx = client.transaction().await.map_err(database_error)?;
    configure_transaction(&tx, timeout).await?;
    for _ in 0..MAX_ATTEMPTS {
        let code = generate_code()?;
        let inserted = tx.execute(
            "INSERT INTO public.user_affiliates(user_id,aff_code) VALUES ($1,$2) ON CONFLICT DO NOTHING",
            &[&user_id, &code],
        ).await.map_err(database_error)?;
        // A conflict may be the user's existing profile or another user's code.
        // Check in a fresh statement so a concurrent creator is now visible.
        if inserted == 1
            || tx
                .query_opt(
                    "SELECT 1 FROM public.user_affiliates WHERE user_id=$1",
                    &[&user_id],
                )
                .await
                .map_err(database_error)?
                .is_some()
        {
            return tx
                .commit()
                .await
                .map_err(|_| RegistrationError::OutcomeUnknown);
        }
    }
    tx.rollback().await.map_err(database_error)?;
    Err(RegistrationError::AffiliateCodeUnavailable)
}

pub(super) async fn bind(
    client: &mut Object,
    user_id: i64,
    code: &str,
    timeout: Duration,
) -> Result<(), RegistrationError> {
    let tx = client.transaction().await.map_err(database_error)?;
    configure_transaction(&tx, timeout).await?;
    // Lock the exact code owner. The counter update consumes only a successful
    // NULL -> inviter transition; a failed increment rolls that transition back.
    tx.execute(
        "WITH inviter AS (
            SELECT user_id FROM public.user_affiliates
            WHERE aff_code=$2 AND user_id>0 AND user_id<>$1
              AND EXISTS (SELECT 1 FROM public.settings WHERE key='affiliate_enabled' AND value='true')
            FOR UPDATE
         ), bound AS (
            UPDATE public.user_affiliates AS child SET inviter_id=i.user_id,updated_at=now()
            FROM inviter i WHERE child.user_id=$1 AND child.inviter_id IS NULL
            RETURNING child.inviter_id
         )
         UPDATE public.user_affiliates AS owner SET aff_count=owner.aff_count+1,updated_at=now()
         FROM bound WHERE owner.user_id=bound.inviter_id",
        &[&user_id, &code],
    ).await.map_err(database_error)?;
    tx.commit()
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)
}
