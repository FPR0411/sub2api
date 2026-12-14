//! WeChat purchase continuation. Only an injected provider double can redeem
//! a code. This path never opens a connection or creates a payment order.
use super::*;
use crate::config::LocalWechatPayment;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

const PATH: &str = "/api/v1/auth/oauth/wechat/payment";
const FRONT: &str = "/auth/wechat/payment/callback";
const NAMES: [&str; 4] = [
    "wechat_payment_oauth_state",
    "wechat_payment_oauth_redirect",
    "wechat_payment_oauth_context",
    "wechat_payment_oauth_scope",
];

pub(super) fn routes(mut router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    for (suffix, callback) in [("start", false), ("callback", true)] {
        router = router.route(
            &format!("{PATH}/{suffix}"),
            get(
                move |State(state): State<Arc<AppState>>, req: Request| async move {
                    let mut response = handle(&state, req, callback).await.unwrap_or_else(|e| e);
                    response
                        .headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    response
                        .headers_mut()
                        .insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
                    response
                },
            ),
        );
    }
    router
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Purchase {
    payment_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    amount: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    order_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan_id: Option<i64>,
}

fn destination(path: &str) -> String {
    if path.len() > 1024 || !safe_path(path) || path.chars().any(char::is_control) {
        return "/purchase".into();
    }
    match path.strip_prefix("/payment") {
        Some(tail) if tail.is_empty() || tail.starts_with('?') => format!("/purchase{tail}"),
        _ => path.to_owned(),
    }
}
fn scope(raw: &str) -> &'static str {
    raw.split([',', ' ', '\t', '\n', '\r'])
        .find_map(|s| match s.trim() {
            "snsapi_userinfo" => Some("snsapi_userinfo"),
            "snsapi_base" => Some("snsapi_base"),
            _ => None,
        })
        .unwrap_or("snsapi_base")
}

async fn handle(state: &AppState, req: Request, callback: bool) -> Result<Response, Response> {
    if req.method() != Method::GET {
        return Err(StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    let cfg = state
        .config
        .panel
        .as_ref()
        .filter(|p| p.local_external_fixture && p.local_wechat_payment.is_some())
        .ok_or_else(|| {
            failure(
                StatusCode::NOT_IMPLEMENTED,
                "OAUTH_EXCHANGE_UNSUPPORTED",
                "payment oauth exchange is unavailable",
            )
        })?;
    let fixture = cfg.local_wechat_payment.as_ref().ok_or_else(unavailable)?;
    let keys = Provider::Wechat.keys();
    let mut requested: Vec<_> = keys.iter().map(String::as_str).collect();
    requested.push("backend_mode_enabled");
    let panel = state.panel.as_ref().ok_or_else(unavailable)?;
    let repo = panel
        .store
        .settings(SettingsLimits {
            value_bytes: 16384,
            output_bytes: 65536,
            ..Default::default()
        })
        .map_err(|_| unavailable())?;
    let values = repo.get_many(&requested).await.map_err(|_| unavailable())?;
    if values.get("backend_mode_enabled") == Some("true") {
        return Err(handler_error(
            StatusCode::FORBIDDEN,
            403,
            "Backend mode is active. Registration and self-service auth flows are disabled.",
        ));
    }
    let args = super::super::usage_args(&req).map_err(|_| oversized())?;
    let arg = |key: &str| args.get(key).map(|s| s.trim()).unwrap_or_default();
    let secure = bind_cookie::secure(&req);
    let load = || -> Result<Client, Response> {
        let mut client = Client::load(Provider::Wechat, &values, "mp")?;
        let base =
            oauth_url(values.get("api_base_url").unwrap_or_default().trim()).ok_or_else(invalid)?;
        let path = base.path().trim_end_matches('/');
        let prefix = path.strip_suffix("/api/v1").unwrap_or(path);
        client.callback = format!(
            "{}{prefix}{PATH}/callback",
            base.origin().ascii_serialization()
        );
        Ok(client)
    };
    if callback {
        if !arg("error").is_empty() {
            return Ok(redirect(
                FRONT,
                "provider_error",
                "provider rejected authorization",
                "",
            ));
        }
        let (code, provided) = (arg("code"), arg("state"));
        if code.is_empty() || provided.is_empty() {
            return Ok(redirect(FRONT, "missing_params", "missing code/state", ""));
        }
        let mut reply = match load() {
            Ok(client) => finish(
                client,
                fixture,
                &cfg.jwt_secret,
                req.headers(),
                code,
                provided,
            )
            .unwrap_or_else(|| redirect(FRONT, "invalid_state", "invalid oauth state", "")),
            Err(_) => redirect(FRONT, "provider_error", "wechat oauth is unavailable", ""),
        };
        for name in NAMES {
            reply
                .headers_mut()
                .append(SET_COOKIE, scoped(name, "", PATH, secure));
        }
        return Ok(reply);
    }
    let mut client = load()?;
    let kind = arg("payment_type");
    if !matches!(kind, "wxpay" | "wxpay_direct") {
        return Err(handler_error(
            StatusCode::BAD_REQUEST,
            400,
            "Invalid payment type",
        ));
    }
    let to = destination(arg("redirect"));
    client.scope = scope(arg("scope")).into();
    let purchase = Purchase {
        payment_type: kind.into(),
        amount: arg("amount").into(),
        order_type: arg("order_type").into(),
        plan_id: arg("plan_id").parse().ok().filter(|id| *id > 0),
    };
    let context = serde_json::to_string(&purchase).map_err(|_| invalid())?;
    if context.len() > 1024 {
        return Err(oversized());
    }
    let mut prefix = [0u8; 24];
    prefix[..8].copy_from_slice(&(fixture.now)().to_be_bytes());
    getrandom::fill(&mut prefix[8..]).map_err(|_| unavailable())?;
    let state = client.bound_state(&cfg.jwt_secret, &prefix, &["payment", &to, &context]);
    let url = client.authorize(&state, "", "").ok_or_else(invalid)?;
    let mut response = (StatusCode::FOUND, [(LOCATION, url)]).into_response();
    for (name, raw) in NAMES
        .into_iter()
        .zip([&state, &to, &context, &client.scope])
    {
        response
            .headers_mut()
            .append(SET_COOKIE, scoped(name, &B64.encode(raw), PATH, secure));
    }
    Ok(response)
}

fn finish(
    mut client: Client,
    fixture: &LocalWechatPayment,
    secret: &str,
    headers: &axum::http::HeaderMap,
    code: &str,
    provided: &str,
) -> Option<Response> {
    let [state, to, context, requested] = NAMES.map(|name| read_cookie(headers, name));
    let (state, to, context, requested) = (state?, to?, context?, requested?);
    if state != provided || destination(&to) != to || scope(&requested) != requested {
        return None;
    }
    let bytes = B64.decode(&state).ok()?;
    if bytes.len() != 40 {
        return None;
    }
    let at = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    let now = (fixture.now)();
    if now.checked_sub(at)? >= 600 {
        return None;
    }
    client.scope = requested;
    let expected = client.bound_state(secret, &bytes[..24], &["payment", &to, &context]);
    if !bool::from(expected.as_bytes().ct_eq(state.as_bytes())) {
        return None;
    }
    let purchase: Purchase = serde_json::from_str(&context).ok()?;
    if !matches!(purchase.payment_type.as_str(), "wxpay" | "wxpay_direct") {
        return None;
    }
    let Some((id, returned_scope)) = (fixture.exchange)(code) else {
        return Some(redirect(
            FRONT,
            "token_exchange_failed",
            "failed to exchange oauth code",
            "",
        ));
    };
    let id = id.trim();
    if !valid_id(id) {
        return Some(redirect(FRONT, "missing_openid", "missing openid", ""));
    }
    let scope = if returned_scope.trim().is_empty() {
        &client.scope
    } else {
        returned_scope.trim()
    };
    let mut claims = json!({"tk":"wechat_payment_resume","openid":id,"pt":"wxpay","rd":to,"scp":scope,"iat":now,"exp":now.checked_add(900)?});
    claims["ot"] = if purchase.order_type.is_empty() {
        "balance".into()
    } else {
        purchase.order_type.into()
    };
    if !purchase.amount.is_empty() {
        claims["amt"] = purchase.amount.into();
    }
    if let Some(id) = purchase.plan_id {
        claims["pid"] = id.into();
    }
    let payload = B64.encode(serde_json::to_vec(&claims).ok()?);
    let key = hmac::Key::new(hmac::HMAC_SHA256, fixture.signing_key.as_ref());
    let tag = B64.encode(hmac::sign(&key, payload.as_bytes()).as_ref());
    let mut header = HeaderValue::from_str(&format!(
        "{FRONT}#redirect={}&wechat_resume_token={payload}.{tag}",
        query_escape(&to)
    ))
    .ok()?;
    header.set_sensitive(true);
    Some((StatusCode::FOUND, [(LOCATION, header)]).into_response())
}
