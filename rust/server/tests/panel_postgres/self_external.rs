//! Browser start contracts only: no redirects are followed and no external calls are made.
use super::*;
use axum::http::{
    HeaderMap,
    header::{LOCATION, SET_COOKIE},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use futures_util::FutureExt;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, panic::AssertUnwindSafe};

const ROOT: &str = "/api/v1/auth/oauth";
const CLIENT_SECRET: &str = "fixture-external-secret-never-return";
const PROVIDERS: [&str; 5] = ["github", "google", "oidc", "dingtalk", "wechat"];

struct Reply(StatusCode, HeaderMap, Vec<u8>);

async fn send(router: &axum::Router, method: &str, suffix: &str, token: &str) -> Reply {
    let mut req = Request::builder()
        .method(method)
        .uri(format!("{ROOT}/{suffix}"))
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 19073))))
        .header("x-forwarded-proto", "https")
        .header("content-type", "application/json");
    if !token.is_empty() {
        req = req.header("cookie", format!("oauth_bind_access_token={token}"));
    }
    let body = if method == "POST" {
        Body::from(r#"{"intent":"bind","tencent_captcha_ticket":"synthetic-proof"}"#)
    } else {
        Body::empty()
    };
    let (parts, body) = router
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap()
        .into_parts();
    let bytes = body.collect().await.unwrap().to_bytes().to_vec();
    for chunk in parts
        .headers
        .values()
        .map(|v| v.as_bytes())
        .chain([bytes.as_slice()])
    {
        for secret in [CLIENT_SECRET, "synthetic-proof", token, SECRET] {
            assert!(
                secret.is_empty() || !chunk.windows(secret.len()).any(|w| w == secret.as_bytes())
            );
        }
    }
    Reply(parts.status, parts.headers, bytes)
}

fn cookies(r: &Reply, provider: &str) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    for h in r.1.get_all(SET_COOKIE) {
        let header = h.to_str().unwrap();
        let (pair, attrs) = header.split_once(';').unwrap();
        let (name, encoded) = pair.split_once('=').unwrap();
        let path = if name.starts_with("oauth_") || name.starts_with("email_") {
            ROOT.to_string()
        } else {
            format!("{ROOT}/{provider}")
        };
        assert!(
            attrs.contains(&format!("Path={path};"))
                && attrs.contains("HttpOnly")
                && attrs.contains("Secure")
                && attrs.contains("SameSite=Lax")
        );
        assert!(attrs.contains(if encoded.is_empty() {
            "Max-Age=0"
        } else {
            "Max-Age=600"
        }));
        assert!(
            result
                .insert(
                    name.into(),
                    String::from_utf8(B64.decode(encoded).unwrap()).unwrap()
                )
                .is_none()
        );
    }
    result
}

fn check_start(r: &Reply, provider: &str, post: bool) -> String {
    assert_eq!(
        r.0,
        if post {
            StatusCode::OK
        } else {
            StatusCode::FOUND
        },
        "{provider}"
    );
    assert_eq!(r.1["cache-control"], "no-store");
    assert_eq!(r.1["referrer-policy"], "no-referrer");
    let url = if post {
        assert!(!r.1.contains_key(LOCATION));
        let body: serde_json::Value = serde_json::from_slice(&r.2).unwrap();
        assert_eq!(body["code"], 0);
        reqwest::Url::parse(body["data"]["authorize_url"].as_str().unwrap()).unwrap()
    } else {
        reqwest::Url::parse(r.1[LOCATION].to_str().unwrap()).unwrap()
    };
    let q: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    let map = cookies(r, provider);
    let email = matches!(provider, "github" | "google");
    let prefix = if email { "email" } else { provider };
    let state = &map[&format!("{prefix}_oauth_state")];
    assert!(B64.decode(state).unwrap().len() == 32 && *state == q["state"]);
    assert_eq!(q["response_type"], "code");
    assert_eq!(
        q["redirect_uri"],
        format!("https://panel.invalid{ROOT}/{provider}/callback")
    );
    assert_eq!(
        q[if provider == "wechat" {
            "appid"
        } else {
            "client_id"
        }],
        "fixture-app"
    );
    assert_eq!(map[&format!("{prefix}_oauth_redirect")], "/dashboard");
    assert_eq!(map["oauth_promo_code"], "promo");
    if email {
        assert_eq!(map["email_oauth_provider"], provider);
        assert_eq!(map["email_oauth_affiliate"], "aff");
        assert!(!map.contains_key("oauth_pending_browser_session"));
    } else {
        assert!(
            map["oauth_pending_browser_session"] != *state
                && map["oauth_pending_session"].is_empty()
        );
        assert_eq!(map[&format!("{provider}_oauth_intent")], "login");
        assert!(map[&format!("{provider}_oauth_bind_user")].is_empty());
    }
    match provider {
        "github" => assert!(
            url.as_str()
                .starts_with("https://github.com/login/oauth/authorize?")
                && q["scope"] == "read:user user:email"
        ),
        "google" => assert!(
            url.as_str()
                .starts_with("https://accounts.google.com/o/oauth2/v2/auth?")
                && q["scope"] == "openid email profile"
        ),
        "oidc" => {
            assert_eq!(url.host_str(), Some("issuer.invalid"));
            assert!(q["nonce"] == map["oidc_oauth_nonce"] && q["nonce"] != *state);
            let v = &map["oidc_oauth_verifier"];
            assert!(
                q["code_challenge_method"] == "S256"
                    && q["code_challenge"] == B64.encode(Sha256::digest(v.as_bytes()))
                    && !url.as_str().contains(v)
            );
        }
        "dingtalk" => {
            assert!(url.host_str() == Some("login.dingtalk.com") && q["prompt"] == "consent")
        }
        "wechat" => assert!(
            url.host_str() == Some("open.weixin.qq.com")
                && q["scope"] == "snsapi_login"
                && url.fragment() == Some("wechat_redirect")
                && map["wechat_oauth_mode"] == "open"
        ),
        _ => unreachable!(),
    }
    state.clone()
}

fn settings() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for provider in PROVIDERS {
        let prefix = match provider {
            "google" | "github" => format!("{provider}_oauth"),
            _ => format!("{provider}_connect"),
        };
        let id = if provider == "wechat" {
            "app_id"
        } else {
            "client_id"
        };
        let secret = if provider == "wechat" {
            "app_secret"
        } else {
            "client_secret"
        };
        map.insert(format!("{prefix}_enabled"), "true".into());
        map.insert(format!("{prefix}_{id}"), "fixture-app".into());
        map.insert(format!("{prefix}_{secret}"), CLIENT_SECRET.into());
        map.insert(
            format!("{prefix}_redirect_url"),
            format!("https://panel.invalid{ROOT}/{provider}/callback"),
        );
        if provider != "dingtalk" {
            map.insert(
                format!("{prefix}_frontend_redirect_url"),
                "/auth/callback".into(),
            );
        }
    }
    for (k, v) in [
        ("backend_mode_enabled", "false"),
        ("turnstile_enabled", "false"),
        ("tencent_captcha_enabled", "false"),
        ("aliyun_captcha_enabled", "false"),
        ("oidc_connect_issuer_url", "https://issuer.invalid"),
        (
            "oidc_connect_authorize_url",
            "https://issuer.invalid/authorize",
        ),
        ("oidc_connect_token_url", "https://issuer.invalid/token"),
        ("oidc_connect_jwks_url", "https://issuer.invalid/keys"),
        ("oidc_connect_userinfo_url", ""),
        ("oidc_connect_discovery_url", ""),
        ("oidc_connect_scopes", "openid email"),
        ("oidc_connect_token_auth_method", "client_secret_post"),
        ("oidc_connect_use_pkce", "true"),
        ("oidc_connect_validate_id_token", "true"),
        ("oidc_connect_clock_skew_seconds", "30"),
        ("oidc_connect_allowed_signing_algs", "RS256"),
        ("wechat_connect_open_enabled", "true"),
        ("wechat_connect_mp_enabled", "true"),
        ("wechat_connect_mobile_enabled", "false"),
        ("wechat_connect_mode", "open"),
        ("wechat_connect_scopes", "snsapi_login"),
    ] {
        map.insert(k.into(), v.into());
    }
    for mode in ["open", "mp", "mobile"] {
        for field in ["app_id", "app_secret"] {
            map.insert(format!("wechat_connect_{mode}_{field}"), String::new());
        }
    }
    map
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL and serial settings access"]
async fn external_starts_require_opt_in_proof_and_scoped_browser_state() {
    let mut f = Fixture::new().await;
    let settings = settings();
    let keys: Vec<_> = settings.keys().cloned().collect();
    let values: Vec<_> = settings.values().cloned().collect();
    // Keep the snapshot inside the isolated database, never in test output.
    f.db.execute("CREATE TEMP TABLE external_before AS SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)", &[&keys]).await.unwrap();
    let result=AssertUnwindSafe(async {
        f.db.execute("INSERT INTO public.settings(key,value) SELECT * FROM unnest($1::text[],$2::text[]) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&keys,&values]).await.unwrap();
        let (id,email,version)=f.user("user").await;
        let token=signed_token(id,&email,"user",version);
        let ordinary=application(panel_config()).unwrap();
        let mut config=panel_config();
        config.panel.as_mut().unwrap().local_external_fixture=true;
        let app=application(config).unwrap();
        for provider in PROVIDERS {
            let path=format!("{provider}/start?redirect=%2F%2Funsafe.invalid&promo_code=promo&aff=aff&state=ignored");
            let blocked=send(&ordinary,"GET",&path,"").await;
            assert_eq!(blocked.0,StatusCode::NOT_IMPLEMENTED);
            assert!(!blocked.1.contains_key(LOCATION) && !blocked.1.contains_key(SET_COOKIE));
            let a=check_start(&send(&app,"GET",&path,"").await,provider,false);
            let b=check_start(&send(&app,"POST",&path,"").await,provider,true);
            assert!(a!=b);
            let bind=format!("{provider}/bind/start?intent=login");
            let rejected=send(&app,"GET",&bind,"").await;
            if matches!(provider,"github"|"google") {
                assert!(!rejected.1.contains_key(LOCATION) && !rejected.1.contains_key(SET_COOKIE));
            } else {
                assert_eq!(rejected.0,StatusCode::UNAUTHORIZED);
                let stale=signed_token(id,&email,"user",version^1);
                assert_eq!(send(&app,"GET",&bind,&stale).await.0, StatusCode::UNAUTHORIZED);
                let accepted=send(&app,"GET",&bind,&token).await;
                assert_eq!(accepted.0,StatusCode::FOUND);
                let map=cookies(&accepted,provider);
                assert!(map["oauth_bind_access_token"].is_empty());
                assert_eq!(map[&format!("{provider}_oauth_intent")],"bind_current_user");
                let signed=&map[&format!("{provider}_oauth_bind_user")];
                let key=ring::hmac::Key::new(ring::hmac::HMAC_SHA256,SECRET.as_bytes());
                assert!(*signed==format!("{id}.{}", B64.encode(ring::hmac::sign(&key,id.to_string().as_bytes()).as_ref())));
            }
        }
        assert_eq!(send(&app,"GET","wechat/start?mode=mobile","").await.0,StatusCode::BAD_REQUEST);
        let mp=send(&app,"GET","wechat/start?mode=mp","").await;
        assert!(mp.1[LOCATION].to_str().unwrap().starts_with("https://open.weixin.qq.com/connect/oauth2/authorize?"));
        assert_eq!(cookies(&mp,"wechat")["wechat_oauth_mode"],"mp");
        for _ in 1..20 { assert_eq!(send(&app,"POST","github/start","").await.0,StatusCode::OK); }
        assert_eq!(send(&app,"POST","github/start","").await.0,StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(send(&app,"POST","google/start","").await.0,StatusCode::OK);
        for (key,value,path,status) in [
            ("google_oauth_enabled","false","google/start",StatusCode::NOT_FOUND),
            ("github_oauth_client_secret","","github/start",StatusCode::INTERNAL_SERVER_ERROR),
            ("oidc_connect_token_url","","oidc/start",StatusCode::NOT_IMPLEMENTED),
            ("wechat_connect_redirect_url","https://unsafe@panel.invalid/callback","wechat/start",StatusCode::INTERNAL_SERVER_ERROR),
            ("tencent_captcha_enabled","true","dingtalk/start?intent=bind",StatusCode::NOT_IMPLEMENTED),
            ("backend_mode_enabled","true","dingtalk/bind/start",StatusCode::FORBIDDEN),
        ] {
            f.db.execute("UPDATE public.settings SET value=$2 WHERE key=$1", &[&key,&value]).await.unwrap();
            let res=send(&app,"GET",path,"").await;
            assert_eq!(res.0,status,"{path}");
            assert!(!res.1.contains_key(SET_COOKIE) && !res.1.contains_key(LOCATION));
        }
    }).catch_unwind().await;
    let restored=f.db.execute("WITH removed AS (DELETE FROM public.settings s WHERE key=ANY($1) AND NOT EXISTS (SELECT 1 FROM external_before b WHERE b.key=s.key)) UPDATE public.settings s SET value=b.value,updated_at=b.updated_at FROM external_before b WHERE b.key=s.key", &[&keys]).await;
    f.cleanup().await;
    restored.unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL and serial settings access"]
async fn payment_oauth_preserves_the_purchase_and_uses_distinct_signed_resume_claims() {
    use ring::hmac;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NOW: AtomicU64 = AtomicU64::new(10000);
    const ROUTE: &str = "wechat/payment";
    const START: &str = "wechat/payment/start?payment_type=wxpay_direct&redirect=%2Fpayment%3Ffrom%3Dwechat&scope=unrecognized%2Csnsapi_userinfo&amount=12.5&plan_id=7&order_type=subscription";
    let mut f = Fixture::new().await;
    let mut settings = settings();
    settings.insert("api_base_url".into(), "https://panel.invalid/api/v1".into());
    let keys: Vec<_> = settings.keys().cloned().collect();
    let values: Vec<_> = settings.values().cloned().collect();
    f.db.execute("CREATE TEMP TABLE payment_before AS SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)", &[&keys]).await.unwrap();
    let result = AssertUnwindSafe(async {
        f.db.execute("INSERT INTO public.settings(key,value) SELECT * FROM unnest($1::text[],$2::text[]) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&keys,&values]).await.unwrap();
        let mut config = panel_config();
        assert_eq!(send(&application(config.clone()).unwrap(),"GET",START,"").await.0,StatusCode::NOT_IMPLEMENTED);
        let panel = config.panel.as_mut().unwrap();
        panel.local_external_fixture = true;
        let mut signing_key = [0u8;32];
        getrandom::fill(&mut signing_key).unwrap();
        panel.local_wechat_payment = Some(sub2api_server::config::LocalWechatPayment {
            signing_key: zeroize::Zeroizing::new(signing_key), now: || NOW.load(Ordering::SeqCst),
            exchange: |code| (code=="synthetic-code").then(|| ("fixture-open-id".to_owned(),"snsapi_base".to_owned())),
        });
        let app = application(config).unwrap();
        let invalid = send(&app,"GET","wechat/payment/start?payment_type=other","").await;
        assert_eq!(invalid.0,StatusCode::BAD_REQUEST);
        assert!(!invalid.1.contains_key(SET_COOKIE));
        let start = send(&app,"GET",START,"").await;
        assert_eq!(start.0,StatusCode::FOUND);
        let jar = cookies(&start,ROUTE);
        assert_eq!(jar.len(),4);
        let state = &jar["wechat_payment_oauth_state"];
        let url = reqwest::Url::parse(start.1[LOCATION].to_str().unwrap()).unwrap();
        assert_eq!(url.host_str(),Some("open.weixin.qq.com"));
        let args:BTreeMap<_,_> = url.query_pairs().collect();
        assert!(args["state"]==*state && args["scope"]=="snsapi_userinfo");
        assert_eq!(args["redirect_uri"],"https://panel.invalid/api/v1/auth/oauth/wechat/payment/callback");
        assert_eq!(jar["wechat_payment_oauth_redirect"],"/purchase?from=wechat");
        let query = format!("code=synthetic-code&state={state}");
        let mut wrong = jar.clone();
        wrong.insert("wechat_payment_oauth_redirect".into(),"/other".into());
        let denied = callback(&app,ROUTE,&query,&wrong).await;
        assert!(denied.1[LOCATION].to_str().unwrap().contains("#error=invalid_state&"));
        assert_eq!(cookies(&denied,ROUTE).len(),4);
        let res = callback(&app,ROUTE,&query,&jar).await;
        assert_eq!(res.0,StatusCode::FOUND);
        assert_eq!(res.1["cache-control"],"no-store");
        let cleared = cookies(&res,ROUTE);
        assert!(cleared.len()==4 && cleared.values().all(String::is_empty));
        let location = res.1[LOCATION].to_str().unwrap();
        assert!(location.starts_with("/auth/wechat/payment/callback#") && !location.contains("fixture-open-id"));
        let fragment = location.split_once('#').unwrap().1;
        let parts:BTreeMap<_,_> = form_urlencoded::parse(fragment.as_bytes()).collect();
        assert_eq!(parts["redirect"],"/purchase?from=wechat");
        let (payload,tag) = parts["wechat_resume_token"].split_once('.').unwrap();
        let key = hmac::Key::new(hmac::HMAC_SHA256,&signing_key);
        assert!(hmac::verify(&key,payload.as_bytes(),&B64.decode(tag).unwrap()).is_ok());
        let claims:serde_json::Value=serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
        assert!(claims==serde_json::json!({"tk":"wechat_payment_resume","openid":"fixture-open-id","pt":"wxpay","amt":"12.5","ot":"subscription","pid":7,"rd":"/purchase?from=wechat","scp":"snsapi_base","iat":10000,"exp":10900}));
        let another = cookies(&send(&app,"GET",START,"").await,ROUTE);
        NOW.store(10601,Ordering::SeqCst);
        let expired = callback(&app,ROUTE,&format!("code=synthetic-code&state={}",another["wechat_payment_oauth_state"]),&another).await;
        assert!(expired.1[LOCATION].to_str().unwrap().contains("#error=invalid_state&"));
    }).catch_unwind().await;
    let restored=f.db.execute("WITH removed AS (DELETE FROM public.settings s WHERE key=ANY($1) AND NOT EXISTS (SELECT 1 FROM payment_before b WHERE b.key=s.key)) UPDATE public.settings s SET value=b.value,updated_at=b.updated_at FROM payment_before b WHERE b.key=s.key", &[&keys]).await;
    f.cleanup().await;
    restored.unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

async fn callback(
    app: &axum::Router,
    provider: &str,
    args: &str,
    jar: &BTreeMap<String, String>,
) -> Reply {
    let header = jar
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", B64.encode(v)))
        .collect::<Vec<_>>()
        .join("; ");
    let req = Request::builder()
        .method("GET")
        .uri(format!("{ROOT}/{provider}/callback?{args}"))
        .header("cookie", header)
        .header("x-forwarded-proto", "https")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 19073))))
        .body(Body::empty())
        .unwrap();
    let (parts, body) = app.clone().oneshot(req).await.unwrap().into_parts();
    let body = body.collect().await.unwrap().to_bytes().to_vec();
    for bytes in parts
        .headers
        .values()
        .map(|h| h.as_bytes())
        .chain([body.as_slice()])
    {
        for needle in [
            CLIENT_SECRET,
            SECRET,
            "synthetic-code",
            "unsafe.invalid",
            "access_token=",
            "refresh_token=",
        ] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()));
        }
    }
    Reply(parts.status, parts.headers, body)
}

fn check_error(r: &Reply, provider: &str, error: &str, clear: bool) {
    assert_eq!(r.0, StatusCode::FOUND, "{provider}: {error}");
    let path = if provider == "dingtalk" {
        "/auth/dingtalk/callback"
    } else {
        "/auth/callback"
    };
    let location = r.1[LOCATION].to_str().unwrap();
    assert!(location.starts_with(&format!("{path}#error={error}&")));
    assert_eq!(r.1["cache-control"], "no-store");
    assert_eq!(r.1["referrer-policy"], "no-referrer");
    let cleared = cookies(r, provider);
    if clear {
        assert!(cleared.values().all(String::is_empty));
        assert!(cleared.contains_key("oauth_promo_code"));
        assert!(!cleared.contains_key("oauth_pending_browser_session"));
        let prefix = if matches!(provider, "github" | "google") {
            "email"
        } else {
            provider
        };
        assert!(cleared.contains_key(&format!("{prefix}_oauth_state")));
    } else {
        assert!(cleared.is_empty());
    }
}

#[tokio::test]
#[ignore = "requires opted-in disposable PostgreSQL and serial settings access"]
async fn external_callbacks_check_browser_context_without_exchanging_codes() {
    let mut f = Fixture::new().await;
    let settings = settings();
    let keys: Vec<_> = settings.keys().cloned().collect();
    let values: Vec<_> = settings.values().cloned().collect();
    f.db.execute("CREATE TEMP TABLE callbacks_before AS SELECT key,value,updated_at FROM public.settings WHERE key=ANY($1)", &[&keys]).await.unwrap();
    let result=AssertUnwindSafe(async {
        f.db.execute("INSERT INTO public.settings(key,value) SELECT * FROM unnest($1::text[],$2::text[]) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", &[&keys,&values]).await.unwrap();
        let (id,email,version)=f.user("user").await;
        let token=signed_token(id,&email,"user",version);
        let ordinary=application(panel_config()).unwrap();
        let mut config=panel_config();
        config.panel.as_mut().unwrap().local_external_fixture=true;
        let app=application(config).unwrap();
        let snapshot=async || -> (i64,i64) {
            let r=f.db.query_one("SELECT (SELECT count(*) FROM public.pending_auth_sessions), (SELECT count(*) FROM public.auth_identities WHERE user_id=$1)", &[&id]).await.unwrap();
            (r.get(0),r.get(1))
        };
        let before=snapshot().await;
        for p in PROVIDERS {
            let is_email=matches!(p,"github"|"google");
            let prefix=if is_email {"email"} else {p};
            let state_key=format!("{prefix}_oauth_state");
            let started=send(&app,"GET",&format!("{p}/start"),"").await;
            let mut jar=cookies(&started,p);
            let args=format!("code=synthetic-code&state={}&redirect=//unsafe.invalid",jar[&state_key]);
            let denied=callback(&app,p,"error=access_denied&error_description=No+thanks&redirect=//unsafe.invalid",&jar).await;
            check_error(&denied,p,"provider_error",false);
            assert!(denied.1[LOCATION].to_str().unwrap().contains("error_description=No+thanks&error_message=access_denied"));
            check_error(&callback(&app,p,"code=synthetic-code",&jar).await,p,"missing_params",false);
            let off=callback(&ordinary,p,&args,&jar).await;
            assert_eq!(off.0,StatusCode::NOT_IMPLEMENTED);
            assert!(!off.1.contains_key(LOCATION) && !off.1.contains_key(SET_COOKIE));
            let bad_state=if p=="dingtalk" {"csrf"} else {"invalid_state"};
            check_error(&callback(&app,p,"code=synthetic-code&state=wrong",&jar).await,p,bad_state,true);
            jar.insert(format!("{prefix}_oauth_redirect"),"//unsafe.invalid".into());
            let ready=callback(&app,p,&args,&jar).await;
            assert_eq!(ready.0,StatusCode::NOT_IMPLEMENTED);
            assert!(serde_json::from_slice::<serde_json::Value>(&ready.2).unwrap()["reason"]=="OAUTH_EXCHANGE_UNSUPPORTED");
            let cleared=cookies(&ready,p);
            assert!(cleared.contains_key(&state_key) && cleared.values().all(String::is_empty));
            if is_email {
                let other=if p=="github" {"google"} else {"github"};
                check_error(&callback(&app,other,&args,&jar).await,other,"invalid_state",true);
                continue;
            }
            let mut mixed=jar.clone();
            let second=cookies(&send(&app,"GET",&format!("{p}/start"),"").await,p);
            mixed.insert("oauth_pending_browser_session".into(),second["oauth_pending_browser_session"].clone());
            check_error(&callback(&app,p,&args,&mixed).await,p,"invalid_state",true);
            let mut missing=jar.clone();
            missing.remove("oauth_pending_browser_session");
            check_error(&callback(&app,p,&args,&missing).await,p,"missing_browser_session",true);
            if p=="oidc" {
                for field in ["nonce","verifier"] {
                    let mut missing=jar.clone();
                    missing.remove(&format!("oidc_oauth_{field}"));
                    check_error(&callback(&app,p,&args,&missing).await,p,&format!("missing_{field}"),true);
                }
            }
            if p=="wechat" {
                jar.remove("wechat_oauth_mode");
                check_error(&callback(&app,p,&args,&jar).await,p,"invalid_state",true);
            }
            let bound=send(&app,"GET",&format!("{p}/bind/start"),&token).await;
            let mut bind=cookies(&bound,p);
            let bind_args=format!("code=synthetic-code&state={}",bind[&state_key]);
            assert_eq!(callback(&app,p,&bind_args,&bind).await.0,StatusCode::NOT_IMPLEMENTED);
            bind.insert(format!("{p}_oauth_bind_user"),format!("{id}.forged"));
            check_error(&callback(&app,p,&bind_args,&bind).await,p,"invalid_state",true);
        }
        f.db.execute("UPDATE public.settings SET value='' WHERE key='github_oauth_client_secret'", &[]).await.unwrap();
        let misconfigured=callback(&app,"github","error=access_denied",&BTreeMap::new()).await;
        assert_eq!(misconfigured.0,StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!misconfigured.1.contains_key(LOCATION));
        assert_eq!(before,snapshot().await);
    }).catch_unwind().await;
    let restored=f.db.execute("WITH removed AS (DELETE FROM public.settings s WHERE key=ANY($1) AND NOT EXISTS (SELECT 1 FROM callbacks_before b WHERE b.key=s.key)) UPDATE public.settings s SET value=b.value,updated_at=b.updated_at FROM callbacks_before b WHERE b.key=s.key", &[&keys]).await;
    f.cleanup().await;
    restored.unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
