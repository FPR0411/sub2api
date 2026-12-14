//! Public projections for available_channel_handler.go and model_plaza_handler.go.
use super::*;
use axum::{Router, http::header, routing::get};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use sub2api_store::{
    self_channels::{CatalogChannel, CatalogView},
    settings::SettingsValues,
};

pub(crate) fn routes(router: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    router
        .route("/api/v1/channels/available", get(available))
        .route("/api/v1/model-plaza", get(plaza))
}

fn internal() -> Response {
    handler_error(StatusCode::INTERNAL_SERVER_ERROR, 500, "internal error")
}

async fn settings(panel: &Panel, keys: &[&str]) -> Result<SettingsValues, SettingsError> {
    panel
        .store
        .settings(Default::default())?
        .get_many(keys)
        .await
}

async fn available(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let auth = match authenticate_global_request(&state, &request).await {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let panel = state.panel.as_ref().expect("authentication requires panel");
    if !settings(panel, &["available_channels_enabled"])
        .await
        .is_ok_and(|s| s.get("available_channels_enabled") == Some("true"))
    {
        return crate::auth_http::success(json!([]));
    }
    catalog(
        panel,
        request.headers(),
        CatalogView::Available(auth.user.id),
        None,
    )
    .await
}

async fn plaza(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let Some(panel) = state.panel.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel backend is not configured",
        );
    };
    let Ok(flags) = settings(
        panel,
        &[
            "panel_rate_limit_settings",
            "backend_mode_enabled",
            "model_plaza_enabled",
            "model_plaza_require_auth",
            "model_plaza_description",
        ],
    )
    .await
    else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "Panel settings are unavailable",
        );
    };
    // Public IP before optional JWT. Never trust a caller-supplied forwarded address.
    if let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>()
        && let Err(response) =
            panel.check_public_ip(peer.ip(), flags.get("panel_rate_limit_settings"))
    {
        return response;
    }
    // Non-UTF-8 headers and a second non-empty Authorization value are not anonymous.
    let has_credentials = request
        .headers()
        .get_all(header::AUTHORIZATION)
        .iter()
        .any(|v| !v.to_str().is_ok_and(|s| s.trim().is_empty()));
    let user = if has_credentials {
        match authenticate_global_request(&state, &request).await {
            Ok(auth) => Some(auth.user.id),
            Err(response) => return response,
        }
    } else {
        if flags.get("backend_mode_enabled") == Some("true") {
            return handler_error(
                StatusCode::FORBIDDEN,
                403,
                "Backend mode is active. User self-service is disabled.",
            );
        }
        None
    };
    if flags.get("model_plaza_enabled") != Some("true") {
        return handler_error(StatusCode::NOT_FOUND, 404, "Model plaza is not enabled");
    }
    if user.is_none() && flags.get("model_plaza_require_auth") == Some("true") {
        return handler_error(StatusCode::UNAUTHORIZED, 401, "Authentication required");
    }
    catalog(
        panel,
        request.headers(),
        CatalogView::Plaza(user),
        Some(flags.get("model_plaza_description").unwrap_or_default()),
    )
    .await
}

async fn catalog(
    panel: &Panel,
    headers: &HeaderMap,
    view: CatalogView,
    description: Option<&str>,
) -> Response {
    let language = crate::available_groups::preferred_language(
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    );
    let Ok(mut channels) = panel.store.self_channels(view).await else {
        return internal();
    };
    channels.sort_by_cached_key(|ch| ch.name.to_lowercase());
    let mut budget = Budget::default();
    let mut response = if let Some(description) = description {
        let Ok(groups) = plaza_groups(&channels, &language, &mut budget) else {
            return internal();
        };
        let mut response =
            crate::auth_http::success(json!({"groups":groups,"description":description}));
        response.headers_mut().append(
            header::VARY,
            header::HeaderValue::from_static("Accept-Language"),
        );
        response
    } else {
        let Ok(items) = available_channels(&channels, &language, &mut budget) else {
            return internal();
        };
        crate::auth_http::success(Value::Array(items))
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("private, no-store"),
    );
    response
}

// A small input can expand into many copies (composite groups, aliases and
// multi-model price entries). Bound work and retained DTOs, not only DB rows.
#[derive(Default)]
struct Budget {
    work: usize,
    bytes: usize,
}
impl Budget {
    fn charge(&mut self, n: usize) -> Result<(), ()> {
        self.work = self.work.checked_add(n).ok_or(())?;
        (self.work <= 131_072).then_some(()).ok_or(())
    }
    fn keep(&mut self, item: &Value) -> Result<(), ()> {
        self.bytes += serde_json::to_vec(item).map_err(|_| ())?.len();
        (self.bytes <= 4 * 1024 * 1024).then_some(()).ok_or(())
    }
}

#[derive(Clone, Copy)]
struct Model<'a> {
    platform: &'a str,
    name: &'a str,
    price: Option<&'a Value>,
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn supported<'a>(ch: &'a CatalogChannel, budget: &mut Budget) -> Result<Vec<Model<'a>>, ()> {
    // channel.go SupportedModels: concrete prices are always included. Wildcard
    // sources expand only to those same priced names; targets never add names.
    let mut prices = BTreeMap::new();
    for price in &ch.prices {
        let platform = price["platform"].as_str().ok_or(())?;
        for name in array(&price["models"]).iter().filter_map(Value::as_str) {
            budget.charge(1)?;
            if !name.ends_with('*') {
                prices
                    .entry((platform, name.to_lowercase()))
                    .or_insert(Model {
                        platform,
                        name,
                        price: Some(price),
                    });
            }
        }
    }
    let mut result = BTreeMap::new();
    for (platform, entries) in ch.mapping.as_object().into_iter().flatten() {
        let platform = platform.as_str();
        for (source, target) in entries.as_object().into_iter().flatten() {
            budget.charge(1)?;
            if source.ends_with('*') {
                continue;
            }
            let key = (platform, source.to_lowercase());
            let name = prices.get(&key).map_or(source.as_str(), |p| p.name);
            let target = target
                .as_str()
                .filter(|v| !v.is_empty() && !v.ends_with('*'))
                .unwrap_or(source);
            let price = prices
                .get(&(platform, target.to_lowercase()))
                .and_then(|m| m.price);
            result.entry(key).or_insert(Model {
                platform,
                name,
                price,
            });
        }
    }
    for (k, p) in prices {
        result.entry(k).or_insert(p);
    }
    let mut models: Vec<_> = result.into_values().collect();
    models.sort_by_key(|m| (m.platform, m.name));
    Ok(models)
}

const GROUP_FIELDS: &[&str] = &[
    "id",
    "name",
    "platform",
    "subscription_type",
    "rate_multiplier",
    "peak_rate_enabled",
    "peak_start",
    "peak_end",
    "peak_rate_multiplier",
    "is_exclusive",
];
const PLAZA_FIELDS: &[&str] = &[
    "description",
    "image_rate_independent",
    "image_rate_multiplier",
    "video_rate_independent",
    "video_rate_multiplier",
    "long_context_pricing_enabled",
];
fn group_dto(group: &Value, plaza: bool) -> Value {
    let mut dto = json!({});
    for &key in GROUP_FIELDS {
        dto[key] = group[key].clone();
    }
    if plaza {
        for &key in PLAZA_FIELDS {
            dto[key] = group[key].clone();
        }
        if group["user_rate_multiplier"].is_number() {
            dto["user_rate_multiplier"] = group["user_rate_multiplier"].clone();
        }
    }
    dto
}

fn localized(raw: &str, language: &str) -> Result<(String, Value), ()> {
    // Sorting uses the stored name, not the translated one.
    #[derive(serde::Deserialize)]
    struct Original {
        name: String,
    }
    let base: Original = serde_json::from_str(raw).map_err(|_| ())?;
    Ok((base.name, crate::available_groups::project(raw, language)?))
}

fn available_channels(
    channels: &[CatalogChannel],
    language: &str,
    budget: &mut Budget,
) -> Result<Vec<Value>, ()> {
    let mut out = Vec::new();
    for ch in channels {
        let models = supported(ch, budget)?;
        let mut groups = ch
            .groups
            .iter()
            .map(|raw| localized(raw, language))
            .collect::<Result<Vec<_>, _>>()?;
        groups.sort_by(|a, b| a.0.cmp(&b.0));
        let mut sections: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let mut composite = Vec::new();
        for (_, g) in groups {
            let dto = group_dto(&g, false);
            match g["platform"].as_str().ok_or(())? {
                "" => continue,
                "composite" => composite.push(dto),
                p => {
                    budget.keep(&dto)?;
                    sections.entry(p.to_owned()).or_default().push(dto);
                }
            }
        }
        if !composite.is_empty() {
            let mut platforms: BTreeSet<_> = models
                .iter()
                .map(|m| m.platform)
                .filter(|p| !p.is_empty())
                .collect();
            if platforms.is_empty() {
                platforms.insert("composite");
            }
            for p in platforms {
                let section = sections.entry(p.to_owned()).or_default();
                for g in &composite {
                    budget.keep(g)?;
                    section.push(g.clone());
                }
            }
        }
        if sections.is_empty() {
            continue;
        }
        let mut platforms = Vec::new();
        for (platform, groups) in sections {
            budget.charge(models.len())?;
            let mut supported_models = Vec::new();
            for model in models.iter().filter(|m| m.platform == platform) {
                let item = model_dto(model, None, budget)?;
                budget.keep(&item)?;
                supported_models.push(item);
            }
            platforms.push(
                json!({"platform":platform,"groups":groups,"supported_models":supported_models}),
            );
        }
        out.push(json!({"name":ch.name,"description":ch.description,"platforms":platforms}));
    }
    Ok(out)
}

fn concrete(platform: &str) -> bool {
    matches!(
        platform,
        "anthropic"
            | "openai"
            | "gemini"
            | "antigravity"
            | "grok"
            | "kimi"
            | "zhipu"
            | "deepseek"
            | "minimax"
            | "typesafe"
            | "opencode_go"
            | "command_code"
            | "cline"
            | "ollama_cloud"
    )
}

fn plaza_groups(
    channels: &[CatalogChannel],
    language: &str,
    budget: &mut Budget,
) -> Result<Vec<Value>, ()> {
    let mut out = Vec::new();
    // channel_groups has a unique constraint on group_id (migration 081).
    for ch in channels {
        let mut models = supported(ch, budget)?;
        models.sort_by_key(|m| (m.name, m.platform));
        for raw in &ch.groups {
            let (name, g) = localized(raw, language)?;
            let platform = g["platform"].as_str().ok_or(())?;
            let mut visible = Vec::new();
            budget.charge(models.len())?;
            for model in &models {
                if !(if platform == "composite" {
                    concrete(model.platform)
                } else {
                    model.platform == platform
                }) {
                    continue;
                }
                let item = model_dto(model, Some(&g), budget)?;
                budget.keep(&item)?;
                visible.push(item);
            }
            if !visible.is_empty() {
                let mut dto = group_dto(&g, true);
                budget.keep(&dto)?;
                dto["models"] = Value::Array(visible);
                out.push((g["rate_multiplier"].as_f64().ok_or(())?, name, dto));
            }
        }
    }
    out.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(out.into_iter().map(|(_, _, dto)| dto).collect())
}

fn group_override<'a>(
    g: &'a Value,
    name: &str,
    budget: &mut Budget,
) -> Result<Option<&'a Value>, ()> {
    let name = name.trim().to_lowercase();
    for candidate in
        std::iter::once(name.as_str()).chain(name.rsplit_once(':').map(|(base, _)| base))
    {
        let mut wildcard = None;
        for price in array(&g["model_pricing"]) {
            budget.charge(1)?;
            for pattern in array(&price["models"]).iter().filter_map(Value::as_str) {
                budget.charge(1)?;
                let key = pattern.trim().to_lowercase();
                if key == candidate {
                    return Ok(Some(price));
                }
                if wildcard.is_none()
                    && key
                        .strip_suffix('*')
                        .is_some_and(|p| candidate.starts_with(p))
                {
                    wildcard = Some(price);
                }
            }
        }
        if wildcard.is_some() {
            return Ok(wildcard);
        }
    }
    Ok(None)
}

const PRICES: &[&str] = &[
    "input_price",
    "output_price",
    "cache_write_price",
    "cache_write_1h_price",
    "cache_write_12h_price",
    "cache_read_price",
    "per_request_price",
];
fn numbers(out: &mut Value, raw: &Value, fields: &[&str]) -> Result<(), ()> {
    for &key in fields {
        if !raw[key].is_null() && !raw[key].is_number() {
            return Err(());
        }
        out[key] = raw[key].clone();
    }
    Ok(())
}

fn interval(raw: &Value) -> Result<Value, ()> {
    let mut out = json!({"min_tokens":raw["min_tokens"].as_i64().unwrap_or_default(),"max_tokens":raw["max_tokens"].as_i64()});
    if let Some(label) = raw["tier_label"].as_str().filter(|s| !s.is_empty()) {
        out["tier_label"] = json!(label);
    }
    numbers(&mut out, raw, PRICES)?;
    numbers(
        &mut out,
        raw,
        &[
            "input_multiplier",
            "output_multiplier",
            "cache_write_multiplier",
            "cache_read_multiplier",
        ],
    )?;
    Ok(out)
}

fn pricing(raw: &Value, group: Option<&Value>, budget: &mut Budget) -> Result<Value, ()> {
    let mode = raw["billing_mode"]
        .as_str()
        .filter(|m| !m.is_empty())
        .unwrap_or("token");
    let mut out = json!({"billing_mode":mode});
    numbers(&mut out, raw, PRICES)?;
    numbers(&mut out, raw, &["image_input_price", "image_output_price"])?;
    if let Some(rates) = raw["reasoning_effort_multipliers"]
        .as_object()
        .filter(|r| !r.is_empty())
    {
        if !rates.values().all(Value::is_number) {
            return Err(());
        }
        out["reasoning_effort_multipliers"] = Value::Object(rates.clone());
    }
    let tiers = array(&raw["intervals"]);
    budget.charge(tiers.len())?;
    let mut intervals = Vec::new();
    let image_fields = [
        ("1K", "image_price_1k"),
        ("2K", "image_price_2k"),
        ("4K", "image_price_4k"),
    ];
    if let Some(g) =
        group.filter(|g| mode == "image" && image_fields.iter().any(|(_, k)| g[*k].is_number()))
    {
        for (label, key) in image_fields {
            let value = g[key]
                .as_f64()
                .or_else(|| {
                    tiers
                        .iter()
                        .filter(|iv| iv["tier_label"] == label)
                        .find_map(|iv| iv["per_request_price"].as_f64())
                })
                .or_else(|| raw["per_request_price"].as_f64());
            if let Some(price) = value {
                intervals.push(interval(
                    &json!({"tier_label":label,"per_request_price":price}),
                )?);
            }
        }
    } else {
        for tier in tiers {
            intervals.push(interval(tier)?);
        }
    }
    out["intervals"] = Value::Array(intervals);
    Ok(out)
}

fn model_dto(model: &Model<'_>, group: Option<&Value>, budget: &mut Budget) -> Result<Value, ()> {
    let override_price = match group {
        Some(g) => group_override(g, model.name, budget)?,
        None => None,
    };
    let mut dto = json!({"name":model.name,"platform":model.platform,"pricing":null});
    if let Some(price) = override_price.or(model.price) {
        dto["pricing"] = pricing(price, group.filter(|_| override_price.is_none()), budget)?;
    }
    if group.is_some() {
        // No global LiteLLM/billing schedule provider in the Rust panel yet.
        // Do not invent official prices, tier bases, or effective time schedules.
        dto["official_pricing"] = Value::Null;
    }
    Ok(dto)
}
