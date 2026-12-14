use super::*;
use axum::http::Method;
use futures_util::FutureExt;
use serde_json::{Value, json};
use std::panic::AssertUnwindSafe;

const LIST: &str = "/api/v1/announcements";

async fn read(id: i64, token: &str) -> (StatusCode, Value) {
    panel_request(Method::POST, &format!("{LIST}/{id}/read"), token, "").await
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn announcements_authenticate_before_validating_the_id() {
    let mut f = Fixture::new().await;
    let (id, email, version) = f.user("user").await;
    let token = signed_token(id, &email, "user", version);
    let anonymous = [get(LIST, "bad").await, read(0, "bad").await];
    let mut invalid = Vec::new();
    for raw in ["0", "-1", "abc", "9223372036854775808"] {
        invalid.push(panel_request(Method::POST, &format!("{LIST}/{raw}/read"), &token, "").await);
    }
    f.cleanup().await;
    for (status, body) in anonymous {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(body["code"].is_string());
    }
    for (status, body) in invalid {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body,
            json!({"code":400,"message":"Invalid announcement ID"})
        );
    }
}

async fn list(f: &Fixture, token: &str, query: &str) -> Vec<Value> {
    let (status, body) = get(&format!("{LIST}{query}"), token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["code"], 0);
    body["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["title"] == f.prefix)
        .cloned()
        .collect()
}

async fn check_visibility_and_reads(f: &mut Fixture) {
    let (user, email, version) = f.user("user").await;
    let token = signed_token(user, &email, "user", version);
    let (other, email, version) = f.user("user").await;
    let other_token = signed_token(other, &email, "user", version);
    let group: i64 =
        f.db.query_one(
            "INSERT INTO public.groups(name) VALUES($1) RETURNING id",
            &[&f.prefix],
        )
        .await
        .unwrap()
        .get(0);
    f.db.execute(
        "INSERT INTO public.user_subscriptions(user_id,group_id,starts_at,expires_at)
         VALUES ($1,$3,now()+interval '1 day',now()+interval '2 days'),
                ($2,$3,now()-interval '2 days',now()-interval '1 day')",
        &[&user, &other, &group],
    )
    .await
    .unwrap();
    let target = json!({"any_of":[
        {"all_of":[{"type":"balance","operator":"gt","value":12.5}]},
        {"all_of":[{"type":"balance","operator":"eq","value":12.5},
                   {"type":"subscription","operator":"in","group_ids":[group]}]}
    ]});
    let public: i64 =
        f.db.query_one(
            "INSERT INTO public.announcements(title,content,status,notify_mode)
         VALUES ($1,'public','active','silent') RETURNING id",
            &[&f.prefix],
        )
        .await
        .unwrap()
        .get(0);
    let targeted: i64 = f.db.query_one(
        "INSERT INTO public.announcements(title,content,status,notify_mode,targeting,starts_at,ends_at)
         VALUES ($1,'targeted','active','popup',$2::text::jsonb,now(),now()+interval '1 day') RETURNING id",
        &[&f.prefix, &target.to_string()],
    ).await.unwrap().get(0);
    let hidden = f.db.query(
        r#"INSERT INTO public.announcements(title,content,status,starts_at,ends_at,targeting)
           VALUES ($1,'draft','draft',null,null,'{}'),
                  ($1,'future','active',now()+interval '1 day',null,'{}'),
                  ($1,'expired','active',null,now(),'{}'),
                  ($1,'empty group','active',null,null,'{"any_of":[{"all_of":[]}]}'),
                  ($1,'balance','active',null,null,'{"any_of":[{"all_of":[{"type":"balance","operator":"lt","value":12.5}]}]}')
           RETURNING id"#,
        &[&f.prefix],
    ).await.unwrap();

    let initial = list(f, &token, "").await;
    assert_eq!(initial.len(), 2);
    assert_eq!(initial[0]["id"], targeted);
    assert_eq!(initial[0]["notify_mode"], "popup");
    for field in ["starts_at", "ends_at", "created_at", "updated_at"] {
        assert!(initial[0][field].is_string());
    }
    assert!(initial[0].get("targeting").is_none());
    assert_eq!(
        initial[1],
        json!({
            "id":public,"title":f.prefix,"content":"public","notify_mode":"silent",
            "created_at":initial[1]["created_at"],"updated_at":initial[1]["updated_at"]
        })
    );
    let missing = (
        StatusCode::NOT_FOUND,
        json!({
            "code":404,"message":"announcement not found","reason":"ANNOUNCEMENT_NOT_FOUND"
        }),
    );
    assert_eq!(read(i64::MAX, &token).await, missing);
    for row in hidden {
        assert_eq!(read(row.get(0), &token).await, missing);
    }
    assert_eq!(read(targeted, &other_token).await, missing);
    let (first, second) = tokio::join!(read(targeted, &token), read(targeted, &token));
    for (status, body) in [first, second] {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"], json!({"message":"ok"}));
    }
    let marked = list(f, &token, "").await;
    assert_eq!(marked.len(), 2);
    assert_eq!(marked[0], initial[1]);
    assert_eq!(marked[1]["id"], targeted);
    assert!(marked[1]["read_at"].is_string());
    assert_eq!(read(targeted, &token).await.0, StatusCode::OK);
    assert_eq!(list(f, &token, "?unread_only=no").await, marked);
    for query in ["?unread_only=1", "?unread_only=%20YeS%20&unread_only=0"] {
        assert_eq!(list(f, &token, query).await, initial[1..]);
    }
    assert_eq!(read(public, &token).await.0, StatusCode::OK);
    assert!(list(f, &token, "?unread_only=on").await.is_empty());
    assert_eq!(list(f, &other_token, "").await, initial[1..]);
    let count: i64 =
        f.db.query_one(
            "SELECT count(*) FROM public.announcement_reads WHERE user_id IN ($1,$2)",
            &[&user, &other],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 2);
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL"]
async fn announcements_scope_visibility_and_preserve_the_first_read() {
    let mut f = Fixture::new().await;
    let result = AssertUnwindSafe(check_visibility_and_reads(&mut f))
        .catch_unwind()
        .await;
    // The announcement FK cascades to reads. Clean up even on a failed HTTP assertion.
    let announcements =
        f.db.execute(
            "DELETE FROM public.announcements WHERE title=$1",
            &[&f.prefix],
        )
        .await;
    let subscriptions =
        f.db.execute(
            "DELETE FROM public.user_subscriptions WHERE user_id=ANY($1)",
            &[&f.users],
        )
        .await;
    let groups =
        f.db.execute("DELETE FROM public.groups WHERE name=$1", &[&f.prefix])
            .await;
    f.cleanup().await;
    announcements.unwrap();
    subscriptions.unwrap();
    groups.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
