//! Actual row waits AFTER the repeatable-read password lookup. Ordinary reads
//! are not blocked by these row locks. No timing guess about bcrypt finishing.
use super::*;

#[derive(Clone, Copy)]
enum Late {
    Password,
    Disabled,
    Consumed,
    Target,
    AdminOnly,
    Linked,
    Duplicate,
    Timeout,
}

async fn late(change: Late) -> Reply {
    let mock = Mock::new().await;
    let p = Probe::start(&mock, false).await;
    let db = &p.b.f.db;
    db.batch_execute("BEGIN; SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    match change {
        Late::Password | Late::Disabled => {
            db.query_one(
                "SELECT id FROM public.users WHERE id=$1 FOR UPDATE",
                &[&p.second],
            )
            .await
        }
        Late::Consumed | Late::Target => {
            db.query_one(
                "SELECT id FROM public.pending_auth_sessions WHERE session_token=$1 FOR UPDATE",
                &[&p.token],
            )
            .await
        }
        _ => {
            db.query_one(
                "SELECT key FROM public.settings WHERE key='backend_mode_enabled' FOR UPDATE",
                &[],
            )
            .await
        }
    }
    .unwrap();
    let (seen, reply) = {
        let request = p.check(&p.other, PASSWORD);
        tokio::pin!(request);
        let blocked = async {
            loop {
                let seen:bool=db.query_one("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database()
                    AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",&[]).await.unwrap().get(0);
                if seen {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let (seen, mut early) = tokio::select! {
            result=&mut request=>(false,Some(result)),
            waited=timeout(Duration::from_secs(4),blocked)=>(waited.is_ok(),None),
        };
        if seen {
            let changed=match change {
                Late::Password=>db.execute("UPDATE public.users SET password_hash='fixture-rotated' WHERE id=$1",&[&p.second]).await.unwrap(),
                Late::Disabled=>db.execute("UPDATE public.users SET status='disabled' WHERE id=$1",&[&p.second]).await.unwrap(),
                Late::Consumed=>db.execute("UPDATE public.pending_auth_sessions SET consumed_at=now() WHERE session_token=$1",&[&p.token]).await.unwrap(),
                Late::Target=>db.execute("UPDATE public.pending_auth_sessions SET target_user_id=$1 WHERE session_token=$2",&[&p.b.id,&p.token]).await.unwrap(),
                Late::AdminOnly=>db.execute("UPDATE public.settings SET value='true' WHERE key='backend_mode_enabled'",&[]).await.unwrap(),
                Late::Linked=>db.execute("INSERT INTO public.auth_identities(user_id,provider_type,provider_key,provider_subject) VALUES($1,'linuxdo','linuxdo','A-1_x')",&[&p.b.id]).await.unwrap(),
                Late::Duplicate=>db.execute("UPDATE public.users SET email=$1 WHERE id=$2",&[&format!(" {} ",p.other.to_ascii_uppercase()),&p.b.id]).await.unwrap(),
                Late::Timeout=>{
                    early=Some(timeout(Duration::from_secs(2),&mut request).await.expect("expected bounded row wait"));1
                }
            };
            assert_eq!(changed, 1);
        }
        db.batch_execute("COMMIT").await.unwrap();
        (
            seen,
            match early {
                Some(r) => r,
                None => request.await,
            },
        )
    };
    if matches!(change, Late::Linked) {
        db.execute("DELETE FROM public.auth_identities WHERE user_id=$1 AND provider_type='linuxdo' AND provider_subject='A-1_x'",&[&p.b.id]).await.unwrap();
    }
    let retry = if matches!(change, Late::Timeout) {
        Some(p.check(&p.other, PASSWORD).await)
    } else {
        None
    };
    p.finish().await;
    assert!(seen, "request finished without awaiting the protected row");
    if let Some(r) = retry {
        preserved(&r, 501, UNSUPPORTED);
    }
    reply
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn password_replacement_while_waiting_for_the_user() {
    preserved(&late(Late::Password).await, 401, BAD);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_while_waiting_for_the_user() {
    preserved(&late(Late::Disabled).await, 403, "USER_NOT_ACTIVE");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn consumption_while_waiting_for_the_pending_row() {
    rejected(&late(Late::Consumed).await, 401, CONSUMED);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn changed_target_is_not_the_original_choice() {
    rejected(&late(Late::Target).await, 404, MISSING);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn mode_changed_while_waiting_for_settings() {
    preserved(&late(Late::AdminOnly).await, 403, ADMIN);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn new_subject_owner_during_last_wait_invalidates_choice() {
    rejected(&late(Late::Linked).await, 404, MISSING);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn ambiguous_email_after_last_wait_fails_closed() {
    preserved(&late(Late::Duplicate).await, 503, "SERVICE_UNAVAILABLE");
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn lock_timeout_preserves_cookies_and_releases_all_locks() {
    preserved(&late(Late::Timeout).await, 503, "SERVICE_UNAVAILABLE");
}
