//! User redemption only; registration invitations and trusted fulfillment are separate.
use super::*;
use crate::auth_http::{failure, success};
use sub2api_store::self_redeem::RedeemError;

pub(crate) fn routes(router: axum::Router<Arc<AppState>>) -> axum::Router<Arc<AppState>> {
    router.route("/api/v1/redeem", axum::routing::post(redeem))
}

#[derive(serde::Deserialize)]
struct Input {
    code: String,
}

async fn redeem(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    let bytes = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        axum::body::to_bytes(request.into_body(), 4096),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return failure(
                StatusCode::PAYLOAD_TOO_LARGE,
                "REQUEST_TOO_LARGE",
                "request body exceeds limit",
            );
        }
        Err(_) => {
            return handler_error(
                StatusCode::BAD_REQUEST,
                400,
                "Invalid request: body timed out",
            );
        }
    };
    let input = match serde_json::from_slice::<Input>(&bytes) {
        Ok(input) if !input.code.is_empty() && !input.code.contains('\0') => input,
        _ => {
            return handler_error(
                StatusCode::BAD_REQUEST,
                400,
                "Invalid request: code is required",
            );
        }
    };
    match panel.store.redeem_for_user(&auth.user, &input.code).await {
        Ok(receipt) => success(receipt),
        Err(err) => rejection(err),
    }
}

fn rejection(err: RedeemError) -> Response {
    use RedeemError::*;
    let (status, reason, message) = match err {
        InvalidSubject => (
            StatusCode::UNAUTHORIZED,
            "TOKEN_REVOKED",
            "User authentication changed",
        ),
        RateLimited => (
            StatusCode::TOO_MANY_REQUESTS,
            "REDEEM_RATE_LIMITED",
            "too many failed attempts, please try again later",
        ),
        Locked => (
            StatusCode::CONFLICT,
            "REDEEM_CODE_LOCKED",
            "redeem code is being processed, please try again",
        ),
        NotFound => (
            StatusCode::NOT_FOUND,
            "REDEEM_CODE_NOT_FOUND",
            "redeem code not found",
        ),
        Expired => (
            StatusCode::CONFLICT,
            "REDEEM_CODE_EXPIRED",
            "redeem code expired",
        ),
        Used => (
            StatusCode::CONFLICT,
            "REDEEM_CODE_USED",
            "redeem code already used",
        ),
        MissingGroup => (
            StatusCode::BAD_REQUEST,
            "REDEEM_CODE_INVALID",
            "invalid subscription redeem code: missing group_id",
        ),
        GroupNotFound => (StatusCode::NOT_FOUND, "GROUP_NOT_FOUND", "group not found"),
        NotSubscription => (
            StatusCode::BAD_REQUEST,
            "GROUP_NOT_SUBSCRIPTION_TYPE",
            "group is not a subscription type",
        ),
        SubscriptionNotFound => (
            StatusCode::NOT_FOUND,
            "SUBSCRIPTION_NOT_FOUND",
            "subscription not found",
        ),
        Unsupported(kind) => {
            let message = if kind == "invitation" {
                "invitation codes can only be used during registration".to_owned()
            } else {
                format!("unsupported redeem type: {kind}")
            };
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "code":400, "reason":"REDEEM_CODE_UNSUPPORTED_TYPE", "message":message
                })),
            )
                .into_response();
        }
        Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "redemption could not be confirmed",
        ),
    };
    failure(status, reason, message)
}
