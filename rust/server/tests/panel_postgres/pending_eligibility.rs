//! Eligibility is read-only. Reusing the correct proof after each failure is intentional.
use super::*;
const INVITE: &str = "invitation_code_enabled";
const REQUIRED_INVITE: &str = "INVITATION_CODE_REQUIRED";
const INVALID_INVITE: &str = "INVITATION_CODE_INVALID";
async fn attempt(b: &Binding, raw: &str, email: &str, code: &str, invite: &str) -> Reply {
    let body = Zeroizing::new(
        json!({
            "email":email, "password":"fixture-only", "verify_code":code, "invitation_code":invite
        })
        .to_string(),
    );
    submit(&b.app, CREATE, raw, &body).await
}
async fn seed(b: &Binding, kind: &str, status: &str, expired: bool) -> String {
    b.f.db
        .query_one(
            "INSERT INTO public.redeem_codes(code,type,value,status,expires_at)
      VALUES(md5($1::text),$2,0,$3,CASE WHEN $4 THEN now()-interval '1 day' END) RETURNING code",
            &[
                &format!("{}-{kind}-{status}-{expired}", b.f.prefix),
                &kind,
                &status,
                &expired,
            ],
        )
        .await
        .unwrap()
        .get(0)
}
async fn clear(b: &Binding, codes: &[String]) -> bool {
    let rows =
        b.f.db
            .query(
                "DELETE FROM public.redeem_codes WHERE code=ANY($1)
      RETURNING used_by IS NULL AND used_at IS NULL",
                &[&codes],
            )
            .await
            .unwrap();
    rows.len() == codes.len() && rows.iter().all(|r| r.get::<_, bool>(0))
}
async fn unused(b: &Binding, key: &str) -> bool {
    b.f.db
        .query_one(
            "SELECT status='unused' AND used_by IS NULL AND used_at IS NULL
           FROM public.redeem_codes WHERE code=$1",
            &[&key],
        )
        .await
        .unwrap()
        .get(0)
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn proof_before_invitation_validation_and_neither_is_spent() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    b.set(OPEN, "true").await;
    b.set(INVITE, "true").await;
    let before = version(&b, &token).await;
    let code = deliver(&b, &raw).await;
    let codes = [
        seed(&b, "invitation", "unused", false).await,
        seed(&b, "balance", "unused", false).await,
        seed(&b, "invitation", "used", false).await,
        seed(&b, "invitation", "unused", true).await,
        seed(&b, "invitation", "expired", false).await,
    ];
    let wrong = check(&b, &raw, NEW, "wrong!").await;
    let missing = check(&b, &raw, NEW, &code).await;
    let blank = attempt(&b, &raw, NEW, &code, " \t").await;
    let mut invalid = vec![attempt(&b, &raw, NEW, &code, "missing").await];
    for invite in &codes[1..] {
        invalid.push(attempt(&b, &raw, NEW, &code, invite).await);
    }
    let valid = attempt(&b, &raw, NEW, &code, &format!("  {}\t", codes[0])).await;
    let retry = attempt(&b, &raw, NEW, &code, &codes[0]).await;
    let same =
        version(&b, &token).await == before && unused(&b, &codes[0]).await && quiet(&b).await;
    let clean_codes = clear(&b, &codes).await;
    clean(b, &jar).await;
    preserved(&wrong, 400, BAD);
    preserved(&missing, 400, REQUIRED_INVITE);
    preserved(&blank, 400, REQUIRED_INVITE);
    for reply in invalid {
        preserved(&reply, 400, INVALID_INVITE);
    }
    for reply in [valid, retry] {
        preserved(&reply, 501, UNSUPPORTED);
    }
    assert!(same && clean_codes);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn policy_is_rechecked_after_delivery_and_invitation_takes_precedence() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    b.set(OPEN, "true").await;
    let before = version(&b, &token).await;
    let code = deliver(&b, &raw).await;
    b.set(BLOCK, &json!([NEW]).to_string()).await;
    b.set(ALLOW, r#"["@allowed.invalid"]"#).await;
    b.set(INVITE, "true").await;
    let invite = attempt(&b, &raw, NEW, &code, "missing").await;
    b.set(INVITE, "false").await;
    let blocked = attempt(&b, &raw, NEW, &code, "missing").await;
    b.set(BLOCK, "[]").await;
    let limited = check(&b, &raw, NEW, &code).await;
    b.set(QUOTA, "false").await;
    let suffix = check(&b, &raw, NEW, &code).await;
    b.set(ALLOW, "[]").await;
    let retry = attempt(&b, &raw, NEW, &code, "missing").await;
    let same = version(&b, &token).await == before && quiet(&b).await;
    clean(b, &jar).await;
    preserved(&invite, 400, INVALID_INVITE);
    preserved(&blocked, 400, "EMAIL_BLOCKED");
    preserved(&limited, 400, "EMAIL_DOMAIN_REGISTRATION_LIMIT");
    preserved(&suffix, 400, "EMAIL_SUFFIX_NOT_ALLOWED");
    preserved(&retry, 501, UNSUPPORTED);
    assert!(same);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn alias_collision_is_not_an_exact_account_choice() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let alias = b.email.replace('@', "+other@");
    b.set(OPEN, "true").await;
    let before = version(&b, &token).await;
    let code = deliver_to(&b, &raw, &alias).await;
    b.set(BLOCK, &json!([alias]).to_string()).await;
    let conflict = check(&b, &raw, &alias, &code).await;
    let same = before == version(&b, &token).await;
    let choice = check(&b, &raw, &b.email, "").await;
    let stored = saved(&b, &token, b.id, &b.email).await;
    let email = b.email.clone();
    clean(b, &jar).await;
    preserved(&conflict, 404, "USER_NOT_FOUND");
    assert!(same && stored);
    raw_status(&choice, &email);
}

// Only the disposable fixture database is admitted. Wait until invitation
// lookup blocks before making the exact mailbox visible to the request.
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn exact_owner_appearing_during_invitation_lookup_becomes_a_choice() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    let email = b.email.clone();
    b.set(OPEN, "true").await;
    b.set(INVITE, "true").await;
    b.f.db
        .execute(
            "UPDATE public.users SET email='tmp-'||email WHERE id=$1",
            &[&b.id],
        )
        .await
        .unwrap();
    let code = deliver_to(&b, &raw, &email).await;
    let invite = seed(&b, "invitation", "unused", false).await;
    block_lookup(&b).await;
    b.f.db
        .execute(
            "UPDATE public.users SET email=$1 WHERE id=$2",
            &[&email, &b.id],
        )
        .await
        .unwrap();
    let (reply, waited) = {
        let request = attempt(&b, &raw, &email, &code, &invite);
        tokio::pin!(request);
        let (early, waited) = tokio::select! {
            reply=&mut request=>(Some(reply),false),
            observed=waiting(&b)=>(None,observed),
        };
        b.f.db.batch_execute("COMMIT").await.unwrap();
        match early {
            Some(r) => (r, false),
            None => (request.await, waited),
        }
    };
    let intact = unused(&b, &invite).await && saved(&b, &token, b.id, &email).await;
    let clean_codes = clear(&b, &[invite]).await;
    clean(b, &jar).await;
    raw_status(&reply, &email);
    assert!(waited && intact && clean_codes);
}

async fn block_lookup(b: &Binding) {
    b.f.db
        .batch_execute(
            "BEGIN; SET LOCAL lock_timeout='500ms';
        LOCK TABLE public.redeem_codes IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
}
async fn waiting(b: &Binding) -> bool {
    timeout(Duration::from_secs(2), async {
        loop {
            let waiting: bool =
                b.f.db
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted
                   AND relation='public.redeem_codes'::regclass
                   AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
            if waiting {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancelling_waiting_request_releases_proof_and_allows_retry() {
    let mock = Mock::new().await;
    let (b, jar, token, raw) = ready(&mock).await;
    b.set(OPEN, "true").await;
    b.set(INVITE, "true").await;
    let before = version(&b, &token).await;
    let code = deliver(&b, &raw).await;
    let invite = seed(&b, "invitation", "unused", false).await;
    block_lookup(&b).await;
    let competing = {
        let first = attempt(&b, &raw, NEW, &code, &invite);
        tokio::pin!(first);
        tokio::select! {
            _=&mut first=>None,
            observed=waiting(&b)=>if observed{
                // With no invitation: a free proof would yield REQUIRED_INVITE.
                Some(check(&b,&raw,NEW,&code).await)
            }else{None},
        }
    };
    b.f.db.batch_execute("ROLLBACK").await.unwrap();
    let retry = attempt(&b, &raw, NEW, &code, &invite).await;
    let same = before == version(&b, &token).await && unused(&b, &invite).await;
    let clean_codes = clear(&b, &[invite]).await;
    clean(b, &jar).await;
    preserved(
        &competing.expect("observed blocked invitation query"),
        400,
        BAD,
    );
    preserved(&retry, 501, UNSUPPORTED);
    assert!(same && clean_codes);
}

#[path = "pending_creation_guard.rs"]
mod guard;

#[path = "pending_signup_http.rs"]
mod signup_http;
