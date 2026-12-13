//! A verified mailbox cannot rescue a stale or consumed provider session.
use super::*;

enum Change {
    Expired,
    Consumed,
    Replaced,
    Linked,
    Closed,
    Captcha,
    Targeted,
}

impl Change {
    async fn apply(&self, b: &Binding, token: &str) {
        let db = &b.f.db;
        let update = match self {
            Change::Closed => return b.set(OPEN, "false").await,
            Change::Captcha => return b.set("turnstile_enabled", "true").await,
            Change::Linked => {
                db.execute(
                    "INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject)
                     VALUES($1,'linuxdo','linuxdo','A-1_x')", &[&b.id],
                ).await.unwrap();
                return;
            }
            Change::Targeted => {
                db.execute("UPDATE public.pending_auth_sessions SET target_user_id=$1 WHERE session_token=$2", &[&b.id,&token]).await.unwrap();
                return;
            }
            Change::Expired => "expires_at=now()-interval '1 second'",
            Change::Consumed => "consumed_at=now()",
            Change::Replaced => "redirect_to=redirect_to",
        };
        let sql =
            format!("UPDATE public.pending_auth_sessions SET {update} WHERE session_token=$1");
        db.execute(&sql, &[&token]).await.unwrap();
    }
}

async fn during_lookup(change: Change) -> Reply {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    b.set(OPEN, "true").await;
    b.set(INVITE, "true").await;
    let code = deliver(&b, &raw).await;
    let invite = seed(&b, "invitation", "unused", false).await;
    block_lookup(&b).await;
    let db = &b.f.db;
    let (reply, observed) = {
        let request = attempt(&b, &raw, NEW, &code, &invite);
        tokio::pin!(request);
        let (early, waited) = tokio::select! {
            reply=&mut request=>(Some(reply),false),
            seen=waiting(&b)=>(None,seen),
        };
        // Only mutate after the pre-proof row lock has been released.
        if waited {
            change.apply(&b, &token).await;
        }
        db.batch_execute("COMMIT").await.unwrap();
        (
            match early {
                Some(r) => r,
                None => request.await,
            },
            waited,
        )
    };
    let untouched:bool=db.query_one(
        "SELECT NOT EXISTS(SELECT 1 FROM public.users WHERE email=$1)
         AND NOT EXISTS(SELECT 1 FROM public.identity_adoption_decisions d
             JOIN public.pending_auth_sessions s ON s.id=d.pending_auth_session_id WHERE s.session_token=$2)",
        &[&NEW,&token],
    ).await.unwrap().get(0);
    let intact = unused(&b, &invite).await && untouched;
    if matches!(change, Change::Linked) {
        db.execute(
            "DELETE FROM public.auth_identities WHERE user_id=$1
             AND provider_type='linuxdo' AND provider_subject='A-1_x'",
            &[&b.id],
        )
        .await
        .unwrap();
    }
    let retry = if matches!(change, Change::Closed | Change::Captcha | Change::Linked) {
        b.set(OPEN, "true").await;
        b.set("turnstile_enabled", "false").await;
        Some(attempt(&b, &raw, NEW, &code, &invite).await)
    } else {
        None
    };
    let removed = clear(&b, &[invite]).await;
    clean(b, &jar).await;
    assert!(observed, "invitation lookup never blocked");
    assert!(intact && removed);
    if let Some(retry) = retry {
        preserved(&retry, 501, UNSUPPORTED);
    }
    reply
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn expiration_during_lookup_invalidates_cookies() {
    denied(
        &during_lookup(Change::Expired).await,
        401,
        "PENDING_AUTH_SESSION_EXPIRED",
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn concurrent_consumption_cannot_be_replayed() {
    denied(
        &during_lookup(Change::Consumed).await,
        401,
        "PENDING_AUTH_SESSION_CONSUMED",
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn even_identical_values_are_not_an_original_receipt() {
    denied(
        &during_lookup(Change::Replaced).await,
        404,
        "PENDING_AUTH_SESSION_NOT_FOUND",
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_new_identity_owner_revokes_the_unlinked_choice() {
    denied(
        &during_lookup(Change::Linked).await,
        404,
        "PENDING_AUTH_SESSION_NOT_FOUND",
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn a_competing_target_is_not_a_creation_context() {
    preserved(&during_lookup(Change::Targeted).await, 400, INVALID);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn late_registration_change_keeps_both_codes_retryable() {
    preserved(
        &during_lookup(Change::Closed).await,
        403,
        "REGISTRATION_DISABLED",
    );
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn late_captcha_change_keeps_both_codes_retryable() {
    preserved(
        &during_lookup(Change::Captcha).await,
        503,
        "TURNSTILE_NOT_CONFIGURED",
    );
}
