//! Current-user affiliate and redemption history HTTP contracts.
use super::*;
use axum::http::Method;
use futures_util::FutureExt;
use serde_json::json;
use std::panic::AssertUnwindSafe;

const DETAIL: &str = "/api/v1/user/aff";
const TRANSFER: &str = "/api/v1/user/aff/transfer";
const HISTORY: &str = "/api/v1/redeem/history";

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn affiliate_detail_ensures_one_profile_and_masks_only_owned_invitees() {
    let mut f = Fixture::new().await;
    let result = AssertUnwindSafe(async {
        let (owner, email, version) = f.user("user").await;
        let (child, _, _) = f.user("user").await;
        let (other, _, _) = f.user("user").await;
        let token = signed_token(owner, &email, "user", version);
        let stale = signed_token(owner, &email, "user", version ^ 1);
        for (method, path) in [(Method::GET, DETAIL), (Method::POST, TRANSFER), (Method::GET, HISTORY)] {
            let (status, body) = panel_request(method, path, &stale, "").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(body["code"], "TOKEN_REVOKED");
        }
        let (a, b) = tokio::join!(get(DETAIL, &token), get(DETAIL, &token));
        assert_eq!((a.0, b.0), (StatusCode::OK, StatusCode::OK));
        let code = a.1["data"]["aff_code"].as_str().unwrap();
        assert_eq!(code.len(), 12);
        assert!(code.chars().all(|c| "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(c)));
        assert_eq!(b.1["data"]["aff_code"], code);
        assert_eq!(a.1["data"]["invitees"], json!([]));
        f.db.execute("UPDATE user_affiliates SET aff_count=1, aff_frozen_quota=0.3, aff_history_quota=0.3, aff_rebate_rate_percent=7.25 WHERE user_id=$1", &[&owner]).await.unwrap();
        f.db.execute("INSERT INTO user_affiliates(user_id, aff_code, inviter_id) VALUES ($1, 'C'||$1::bigint::text,$2), ($3,'O'||$3::bigint::text,NULL)", &[&child, &owner, &other]).await.unwrap();
        f.db.execute("INSERT INTO user_affiliate_ledger(user_id, action, amount, source_user_id, frozen_until) VALUES ($1,'accrue',0.1,$2,now()-interval '1 day'), ($1,'accrue',0.2,$2,now()+interval '1 day'), ($3,'accrue',8,$2,NULL)", &[&owner,&child,&other]).await.unwrap();
        let (status, body) = get(&format!("{DETAIL}?user_id={other}"), &token).await;
        assert_eq!(status, StatusCode::OK);
        let d = &body["data"];
        assert_eq!(d["user_id"], owner);
        assert_eq!(d["aff_count"], 1);
        assert!(d.get("inviter_id").is_none());
        assert_eq!(d["aff_quota"], 0.1);
        assert_eq!(d["aff_frozen_quota"], 0.2);
        assert_eq!(d["aff_history_quota"], 0.3);
        assert_eq!(d["effective_rebate_rate_percent"], 7.25);
        assert_eq!(d["invitees"].as_array().unwrap().len(), 1);
        let item = &d["invitees"][0];
        assert_eq!(item["user_id"], child);
        assert_eq!(item["email"], "r***@e***.invalid");
        assert_eq!(item["total_rebate"], 0.3);
        assert!(item["created_at"].is_string());
        assert_eq!(get(DETAIL, &token).await.1["data"]["aff_quota"], 0.1);
    }).catch_unwind().await;
    f.cleanup().await;
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn affiliate_transfer_rolls_back_on_overflow_then_credits_exactly_once() {
    let mut f = Fixture::new().await;
    let result = AssertUnwindSafe(async {
        let (owner, email, version) = f.user("user").await;
        let (other, _, _) = f.user("user").await;
        let token = signed_token(owner, &email, "user", version);
        f.db.execute("INSERT INTO user_affiliates(user_id,aff_code,aff_quota,aff_frozen_quota,aff_history_quota) VALUES ($1,'A'||$1::bigint::text,0.10000001,0.40000002,0.50000003), ($2,'B'||$2::bigint::text,9,0,9)", &[&owner,&other]).await.unwrap();
        f.db.execute("INSERT INTO user_affiliate_ledger(user_id,action,amount,frozen_until) VALUES ($1,'accrue',0.20000002,now()-interval '1 day'), ($1,'accrue',0.2,now()+interval '1 day')", &[&owner]).await.unwrap();
        f.db.execute("UPDATE users SET balance=999999999999.99999999 WHERE id=$1", &[&owner]).await.unwrap();
        let path = format!("{TRANSFER}?user_id={other}");
        assert!(panel_request(Method::POST, &path, &token, "").await.0.is_server_error());
        f.db.query_one("SELECT 1 FROM user_affiliates WHERE user_id=$1 AND aff_quota=0.10000001 AND aff_frozen_quota=0.40000002 AND (SELECT count(*) FROM user_affiliate_ledger WHERE user_id=$1 AND frozen_until IS NOT NULL)=2", &[&owner]).await.unwrap();
        f.db.execute("UPDATE users SET balance=12.5 WHERE id=$1", &[&owner]).await.unwrap();
        let (a, b) = tokio::join!(panel_request(Method::POST, &path, &token, ""), panel_request(Method::POST, &path, &token, ""));
        let (win, lose) = if a.0 == StatusCode::OK { (a,b) } else { (b,a) };
        assert_eq!(win.0, StatusCode::OK);
        assert_eq!(win.1["data"], json!({"transferred_quota":0.30000003,"balance":12.80000003}));
        assert_eq!(lose.0, StatusCode::BAD_REQUEST);
        assert_eq!(lose.1["code"], 400);
        assert_eq!(lose.1["reason"], "AFFILIATE_QUOTA_EMPTY");
        f.db.query_one("SELECT 1 FROM users u JOIN user_affiliates a ON a.user_id=u.id WHERE u.id=$1 AND balance=12.80000003 AND total_recharged=3.55000003 AND aff_quota=0 AND aff_frozen_quota=0.2 AND aff_history_quota=0.50000003", &[&owner]).await.unwrap();
        f.db.query_one("SELECT 1 FROM user_affiliate_ledger WHERE user_id=$1 AND action='transfer' AND amount=0.30000003 AND balance_after=12.80000003 AND aff_quota_after=0 AND aff_frozen_quota_after=0.2 AND aff_history_quota_after=0.50000003 AND source_user_id IS NULL", &[&owner]).await.unwrap();
        f.db.query_one("SELECT 1 FROM users u JOIN user_affiliates a ON a.user_id=u.id WHERE u.id=$1 AND balance=12.5 AND aff_quota=9", &[&other]).await.unwrap();
        f.db.query_one("SELECT 1 FROM audit_logs WHERE actor_user_id=$1 AND action='user.aff.transfer.create' AND status_code=200", &[&owner]).await.unwrap();
    }).catch_unwind().await;
    let cleanup = f.db.execute("DELETE FROM audit_logs WHERE actor_user_id=ANY($1) AND action='user.aff.transfer.create'", &[&f.users]).await;
    f.cleanup().await;
    cleanup.unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn redeem_history_is_read_only_owner_scoped_ordered_and_page_compatible() {
    let mut f = Fixture::new().await;
    let result = AssertUnwindSafe(async {
        let (owner, email, version) = f.user("user").await;
        let (other, _, _) = f.user("user").await;
        let token = signed_token(owner, &email, "user", version);
        f.db.execute("INSERT INTO redeem_codes(code,type,value,status,used_by,used_at,notes) SELECT 'R'||$1::bigint::text||'-'||n, CASE WHEN n=26 THEN 'admin_balance' ELSE 'balance' END, n+0.25,'used', CASE WHEN n=27 THEN $2::bigint ELSE $1 END, now(), 'adjustment' FROM generate_series(1,27) n ORDER BY n", &[&owner,&other]).await.unwrap();
        let (status, body) = get(&format!("{HISTORY}?user_id={other}"), &token).await;
        assert_eq!(status, StatusCode::OK);
        let items = body["data"].as_array().unwrap();
        assert_eq!(items.len(), 25);
        assert!(items.iter().all(|r| r["used_by"] == owner));
        assert_eq!(items[0]["value"], 26.25);
        assert_eq!(items[0]["notes"], "adjustment");
        assert!(items[1].get("notes").is_none());
        assert!(items[1].get("user").is_none());
        let (status, body) = get(&format!("{HISTORY}?page=2&page_size=25"), &token).await;
        assert_eq!(status, StatusCode::OK);
        let page = &body["data"];
        assert_eq!(page["total"], 26);
        assert_eq!(page["pages"], 2);
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["value"], 1.25);
        assert_eq!(get(&format!("{HISTORY}?page_size=200"), &token).await.1["data"]["page_size"], 100);
        for query in ["page=0", "page_size=", "page=9223372036854775807&page_size=2"] {
            assert_eq!(get(&format!("{HISTORY}?{query}"), &token).await.0, StatusCode::BAD_REQUEST);
        }
        f.db.query_one("SELECT 1 FROM redeem_codes WHERE used_by=$1 AND status='used' HAVING count(*)=26", &[&owner]).await.unwrap();
    }).catch_unwind().await;
    let cleanup =
        f.db.execute(
            "DELETE FROM redeem_codes WHERE used_by=ANY($1)",
            &[&f.users],
        )
        .await;
    f.cleanup().await;
    cleanup.unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
