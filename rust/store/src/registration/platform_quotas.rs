//! Snapshot configured platform limits after the account transaction commits.
use super::{RegistrationError, configure_transaction, database_error};
use serde_json::{Value, json};
use std::time::Duration;

// backend/internal/domain/platforms.go, v0.2.28. Only concrete platforms have quotas.
const PLATFORMS: [&str; 14] = [
    "anthropic",
    "openai",
    "gemini",
    "antigravity",
    "grok",
    "kimi",
    "zhipu",
    "deepseek",
    "minimax",
    "opencode_go",
    "typesafe",
    "command_code",
    "cline",
    "ollama_cloud",
];
type Layer = [[Option<f64>; 3]; PLATFORMS.len()];

// Go decodes a whole map per layer. A bad typed field invalidates the layer,
// even on an unregistered platform. Unknown fields on an object are ignored.
fn decode(raw: &str) -> Option<Layer> {
    let mut layer = Layer::default();
    let value = serde_json::from_str::<Value>(raw).ok()?;
    for (platform, limits) in value.as_object()? {
        if limits.is_null() {
            continue;
        }
        let mut fields = [None; 3];
        for (key, value) in limits.as_object()? {
            let Some(index) = ["daily", "weekly", "monthly"]
                .iter()
                .position(|field| key.eq_ignore_ascii_case(field))
            else {
                continue;
            };
            fields[index] = if value.is_null() {
                None
            } else {
                Some(value.as_f64()?)
            };
        }
        if let Some(index) = PLATFORMS.iter().position(|id| id == platform) {
            layer[index] = fields;
        }
    }
    Some(layer)
}

fn snapshot(settings: &[(&str, Option<&str>)]) -> Vec<Value> {
    let get = |key: &str| {
        settings
            .iter()
            .find(|(name, _)| *name == key)
            .and_then(|(_, value)| *value)
            .unwrap_or_default()
    };
    let read = |key| {
        let raw = get(key);
        if matches!(raw.trim(), "" | "{}" | "null") {
            return Layer::default();
        }
        decode(raw).unwrap_or_else(|| {
            eprintln!("Invalid signup platform quota setting {key}");
            Layer::default()
        })
    };
    let global = read("default_platform_quotas");
    let source = if get("auth_source_default_email_grant_on_signup") == "true" {
        read("auth_source_default_email_platform_quotas")
    } else {
        Layer::default()
    };
    let mut rows = Vec::new();
    for (i, platform) in PLATFORMS.iter().enumerate() {
        let [daily, weekly, monthly] = std::array::from_fn(|j| source[i][j].or(global[i][j]));
        if daily.is_some() || weekly.is_some() || monthly.is_some() {
            rows.push(
                json!({"platform":platform, "daily":daily, "weekly":weekly, "monthly":monthly}),
            );
        }
    }
    rows
}

pub(super) async fn persist(
    client: &mut deadpool_postgres::Object,
    user_id: i64,
    settings: &[(&str, Option<&str>)],
    statement_timeout: Duration,
) -> Result<(), RegistrationError> {
    let rows = snapshot(settings);
    if rows.is_empty() {
        return Ok(());
    }
    let batch = Value::Array(rows).to_string();
    let tx = client.transaction().await.map_err(database_error)?;
    configure_transaction(&tx, statement_timeout).await?;
    tx.execute(
        "INSERT INTO public.user_platform_quotas AS existing
            (user_id, platform, daily_limit_usd, weekly_limit_usd, monthly_limit_usd)
         SELECT $1, platform, daily, weekly, monthly
         FROM jsonb_to_recordset($2::text::jsonb) AS rows(
            platform text, daily numeric, weekly numeric, monthly numeric)
         ON CONFLICT (user_id, platform) WHERE deleted_at IS NULL DO UPDATE SET
            daily_limit_usd = COALESCE(existing.daily_limit_usd, EXCLUDED.daily_limit_usd),
            weekly_limit_usd = COALESCE(existing.weekly_limit_usd, EXCLUDED.weekly_limit_usd),
            monthly_limit_usd = COALESCE(existing.monthly_limit_usd, EXCLUDED.monthly_limit_usd),
            updated_at = EXCLUDED.updated_at",
        &[&user_id, &batch],
    )
    .await
    .map_err(database_error)?;
    tx.commit()
        .await
        .map_err(|_| RegistrationError::OutcomeUnknown)
}
