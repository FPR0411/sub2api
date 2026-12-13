//! Exercise the public fixture completion, not a direct call to a grant helper.
use super::*;
use std::time::SystemTime;

const SWITCH: &str = "auth_source_default_linuxdo_grant_on_signup";
const TERMS: &str = "auth_source_default_linuxdo_subscriptions";
const QUOTAS: &str = "auth_source_default_linuxdo_platform_quotas";
const NOTE: &str = "auto assigned by signup defaults";
const DONE: (bool, bool, bool, bool) = (true, true, true, true);
struct Grants {
    f: Fixture,
    saved: Vec<tokio_postgres::Row>,
    global: i64,
    source: i64,
    email: i64,
}
impl Grants {
    async fn new(enabled: bool) -> Self {
        let mut f = Fixture::new().await;
        let tx = f.db.transaction().await.unwrap();
        let mut groups = Vec::new();
        for label in ["global", "source", "email"] {
            let name = format!("rust-grant-{}-{label}", f.session.receipt.session);
            groups.push(tx.query_one(
                "INSERT INTO public.groups(name,subscription_type,is_exclusive) VALUES($1,'subscription',true) RETURNING id",
                &[&name],
            ).await.unwrap().get::<_,i64>(0));
        }
        let [global, source, email] = groups[..] else {
            unreachable!()
        };
        let term = |id: i64, days: i32| json!({"group_id":id,"validity_days":days});
        let policy = [
            ("default_subscriptions",json!([term(global,8)]).to_string()),
            ("default_platform_quotas",r#"{"openai":{"daily":7,"weekly":11,"monthly":41}}"#.into()),
            (SWITCH,enabled.to_string()),
            (TERMS,json!([term(source,2),term(i64::MAX,1),term(source,3)]).to_string()),
            (QUOTAS,
                r#"{"openai":{"daily":0,"weekly":null,"monthly":51},"gemini":{"weekly":9},"unknown":{"daily":1}}"#.into(),
            ),
            ("auth_source_default_email_grant_on_signup","true".into()),
            ("auth_source_default_email_subscriptions",json!([term(email,99)]).to_string()),
            ("auth_source_default_email_platform_quotas",r#"{"openai":{"weekly":999},"grok":{"daily":99}}"#.into()),
        ];
        let keys: Vec<_> = policy.iter().map(|(k, _)| *k).collect();
        let saved = tx
            .query(
                "SELECT id,value,updated_at FROM public.settings WHERE key=ANY($1) FOR UPDATE",
                &[&keys],
            )
            .await
            .unwrap();
        for (key, value) in policy {
            let id: i64 = tx
                .query_one(
                    "INSERT INTO public.settings(key,value) VALUES($1,$2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value RETURNING id",
                    &[&key, &value],
                )
                .await
                .unwrap()
                .get(0);
            if !saved.iter().any(|row| row.get::<_, i64>(0) == id) {
                f.keys.push(id);
            }
        }
        tx.commit().await.unwrap();
        Self {
            f,
            saved,
            global,
            source,
            email,
        }
    }
    async fn submit(&self) -> bool {
        self.f
            .attempt(|_, _| Some(Hold(Arc::default())), |_| true)
            .await
            .is_ok()
    }
    async fn terms(&self) -> Vec<(i64, i32, String)> {
        self.f.db.query(
            "SELECT s.group_id, (extract(epoch FROM (s.expires_at-s.starts_at))/86400)::integer,s.notes
             FROM public.user_subscriptions s JOIN public.users u ON u.id=s.user_id
             WHERE u.email=$1 AND s.status='active' AND s.deleted_at IS NULL ORDER BY s.group_id",
            &[&self.f.email],
        ).await.unwrap().iter().map(|r|(r.get(0),r.get(1),r.get(2))).collect()
    }
    async fn quotas(&self) -> Vec<String> {
        self.f
            .db
            .query(
                "SELECT concat_ws(':',q.platform,coalesce(q.daily_limit_usd::int,-1),
             coalesce(q.weekly_limit_usd::int,-1),coalesce(q.monthly_limit_usd::int,-1))
             FROM public.user_platform_quotas q JOIN public.users u ON u.id=q.user_id
             WHERE u.email=$1 AND q.deleted_at IS NULL ORDER BY q.platform",
                &[&self.f.email],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect()
    }
    async fn clean(mut self) {
        let tx = self.f.db.transaction().await.unwrap();
        for row in self.saved {
            let id: i64 = row.get(0);
            let value: &str = row.get(1);
            let updated: SystemTime = row.get(2);
            tx.execute(
                "UPDATE public.settings SET value=$2,updated_at=$3 WHERE id=$1",
                &[&id, &value, &updated],
            )
            .await
            .unwrap();
        }
        tx.execute(
            "DELETE FROM public.user_platform_quotas q USING public.users u
             WHERE q.user_id=u.id AND u.email=$1",
            &[&self.f.email],
        )
        .await
        .unwrap();
        let groups = [self.global, self.source, self.email];
        let removed = tx
            .execute(
                "DELETE FROM public.groups WHERE id=ANY($1)",
                &[&&groups[..]],
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        self.f.clean().await;
        assert_eq!(removed, 3);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn enabled_source_replaces_terms_and_merges_non_null_fields_only_once() {
    let g = Grants::new(true).await;
    let id = g.source;
    let (a, b) = tokio::join!(g.submit(), g.submit());
    let replay = g.submit().await;
    let terms = g.terms().await;
    let quotas = g.quotas().await;
    let state = g.f.state().await;
    g.clean().await;
    assert_ne!(a, b);
    assert!(!replay);
    assert_eq!(state, DONE);
    assert_eq!(terms, [(id, 5, format!("{NOTE}\n{NOTE}"))]);
    assert_eq!(quotas, ["gemini:-1:9:-1", "openai:0:11:51"]);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn disabled_linuxdo_ignores_both_provider_layers() {
    let g = Grants::new(false).await;
    let id = g.global;
    let committed = g.submit().await;
    let terms = g.terms().await;
    let quotas = g.quotas().await;
    g.clean().await;
    assert!(committed);
    assert_eq!(terms, [(id, 8, NOTE.into())]);
    assert_eq!(quotas, ["openai:7:11:41"]);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn empty_terms_and_malformed_quota_layer_keep_global_defaults() {
    let g = Grants::new(true).await;
    let id = g.global;
    g.f.db
        .execute(
            "UPDATE public.settings SET value=CASE WHEN key=$1 THEN '[]' ELSE $3 END
         WHERE key IN ($1,$2)",
            &[
                &TERMS,
                &QUOTAS,
                &r#"{"openai":{"daily":22},"unknown":{"weekly":"broken"}}"#,
            ],
        )
        .await
        .unwrap();
    let committed = g.submit().await;
    let terms = g.terms().await;
    let quotas = g.quotas().await;
    g.clean().await;
    assert!(committed);
    assert_eq!(quotas, ["openai:7:11:41"]);
    assert_eq!(terms, [(id, 8, NOTE.into())]);
}

async fn wait_for_block(g: &Grants) {
    loop {
        let waited: bool =
            g.f.db
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_locks l WHERE NOT l.granted
             AND pg_backend_pid()=ANY(pg_blocking_pids(l.pid)))",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
        if waited {
            return;
        }
        tokio::time::sleep(Duration::from_millis(4)).await;
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn quota_change_during_final_check_rejects_the_stale_plan() {
    let g = Grants::new(true).await;
    g.f.db
        .batch_execute("BEGIN;SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    g.f.db
        .execute(
            "UPDATE public.settings SET value='{}' WHERE key=$1",
            &[&QUOTAS],
        )
        .await
        .unwrap();
    let (observed, rejected) = {
        let request = g.submit();
        tokio::pin!(request);
        let observed = tokio::select! {_=&mut request=>false,_=wait_for_block(&g)=>true};
        g.f.db.batch_execute("COMMIT").await.unwrap();
        (observed, observed && !request.await)
    };
    let before = g.f.state().await;
    let terms = g.terms().await;
    let quotas = g.quotas().await;
    let retried = g.submit().await;
    let after = g.quotas().await;
    g.clean().await;
    assert!(
        observed && rejected,
        "quota policy did not participate in final validation"
    );
    assert_eq!(before, EMPTY);
    assert!(terms.is_empty() && quotas.is_empty());
    assert!(retried);
    assert_eq!(after, ["openai:7:11:41"]);
}

async fn block_subscription(operation_timeout: Duration) -> Grants {
    let mut g = Grants::new(true).await;
    let pg = "host=127.0.0.1 port=55432 user=postgres dbname=sub2api_rust_panel_test"
        .parse()
        .unwrap();
    g.f.store = LocalStore::new_local(
        pg,
        crate::StoreLimits {
            connections: 1,
            admitted: 1,
            operation_timeout,
            ..Default::default()
        },
    )
    .unwrap();
    // The FK check on inserting a subscription waits for this group row.
    g.f.db
        .batch_execute("BEGIN;SET LOCAL lock_timeout='500ms'")
        .await
        .unwrap();
    g.f.db
        .query_one(
            "SELECT id FROM public.groups WHERE id=$1 FOR UPDATE",
            &[&g.source],
        )
        .await
        .unwrap();
    g
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn one_slot_keeps_admission_across_post_commit_grants() {
    let g = block_subscription(Duration::from_secs(6)).await;
    let (observed, admitted, visible, success) = {
        let request = g.submit();
        tokio::pin!(request);
        let observed = tokio::select! {_=&mut request=>false,_=wait_for_block(&g)=>true};
        let admitted = g.f.store.snapshot().admitted;
        let visible =
            g.f.state().await == DONE && g.terms().await.is_empty() && g.quotas().await.is_empty();
        // Once the account is committed a later edit must not change the
        // pending quota snapshot, even while subscription assignment waits.
        g.f.db
            .execute(
                "UPDATE public.settings SET value='{}' WHERE key=$1",
                &[&QUOTAS],
            )
            .await
            .unwrap();
        g.f.db.batch_execute("COMMIT").await.unwrap();
        (observed, admitted, visible, observed && request.await)
    };
    let terms = g.terms().await;
    let quotas = g.quotas().await;
    let after = g.f.store.snapshot().admitted;
    g.clean().await;
    assert!(observed, "no post-commit subscription write");
    assert!(visible && success);
    assert_eq!((admitted, after), (1, 0));
    assert_eq!(terms.len(), 1);
    assert_eq!(quotas, ["gemini:-1:9:-1", "openai:0:11:51"]);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn subscription_timeout_keeps_account_and_quota_stage_gets_a_fresh_connection() {
    let g = block_subscription(Duration::from_millis(1500)).await;
    let committed = g.submit().await;
    let state = g.f.state().await;
    let quotas = g.quotas().await;
    g.f.db.batch_execute("ROLLBACK").await.unwrap();
    let replay = g.submit().await;
    let terms = g.terms().await;
    g.clean().await;
    assert!(committed && !replay);
    assert_eq!(state, DONE);
    assert!(terms.is_empty());
    assert_eq!(quotas, ["gemini:-1:9:-1", "openai:0:11:51"]);
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn cancelling_post_commit_drops_unpublished_hold_without_replaying_grants() {
    let g = block_subscription(Duration::from_secs(6)).await;
    let drops = Arc::new(AtomicUsize::new(0));
    let observed = {
        let request = g.f.attempt(|_, _| Some(Hold(drops.clone())), |_| true);
        tokio::pin!(request);
        tokio::select! {_=&mut request=>false,_=wait_for_block(&g)=>true}
    };
    let released = drops.load(Ordering::SeqCst);
    let snapshot = g.f.store.snapshot();
    g.f.db.batch_execute("ROLLBACK").await.unwrap();
    let replay = g.submit().await;
    let state = g.f.state().await;
    let terms = g.terms().await;
    let quotas = g.quotas().await;
    g.clean().await;
    assert!(observed && !replay);
    assert_eq!(state, DONE);
    assert_eq!(released, 1);
    assert_eq!((snapshot.connections, snapshot.admitted), (0, 0));
    assert!(terms.is_empty() && quotas.is_empty());
}
