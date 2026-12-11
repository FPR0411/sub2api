//! Public group response projection. Internal fields are not selected by the repository.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Translation {
    name: Option<String>,
    description: Option<String>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct ReasoningMapping {
    from: String,
    to: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    match_type: String,
}

pub(super) fn preferred_language(header: &str) -> String {
    let (mut best, mut weight) = ("", 0.0_f64);
    for part in header.split(',') {
        let (tag, params) = part.split_once(';').unwrap_or((part, ""));
        let tag = tag.trim();
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let q = match params.trim().strip_prefix("q=") {
            Some(q) => match q.trim().parse::<f64>() {
                Ok(q) => q,
                Err(_) => continue,
            },
            None => 1.0,
        };
        if q > weight {
            best = tag;
            weight = q;
        }
    }
    best.replace('_', "-")
}

fn canonical_locale(locale: &str) -> String {
    let mut extension = false;
    locale
        .split('-')
        .enumerate()
        .map(|(i, item)| {
            let mut item = item.to_ascii_lowercase();
            if i != 0 && !extension {
                match item.len() {
                    1 => extension = true,
                    2 => item.make_ascii_uppercase(),
                    4 if item.is_ascii() => item[..1].make_ascii_uppercase(),
                    _ => {}
                }
            }
            item
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn video_family(raw: &str) -> String {
    let lower: String = raw
        .trim()
        .chars()
        .filter_map(|c| c.to_lowercase().next())
        .collect();
    if lower.is_empty() {
        return lower;
    }
    let stripped = ["xai/", "x-ai/", "grok/"]
        .iter()
        .find_map(|prefix| lower.strip_prefix(prefix))
        .unwrap_or(&lower);
    let native = stripped.trim();
    if native.starts_with("grok-imagine-video-1.5") || native == "grok-video-1.5" {
        "grok-imagine-video-1.5".into()
    } else if native.is_empty()
        || matches!(native, "grok-imagine-video" | "grok-imagine-video-preview")
    {
        "grok-imagine-video".into()
    } else if native.starts_with("grok-imagine-video-") {
        native.into()
    } else if stripped.contains("video-1.5") {
        "grok-imagine-video-1.5".into()
    } else if matches!(stripped, "grok-video" | "grok-video-latest") {
        "grok-imagine-video".into()
    } else {
        lower
    }
}

type Prices = BTreeMap<String, BTreeMap<String, f64>>;
type StoredPrices = BTreeMap<String, Option<BTreeMap<String, Option<f64>>>>;
fn video_prices(raw: Value) -> Result<Prices, ()> {
    let raw: Option<StoredPrices> = serde_json::from_value(raw).map_err(|_| ())?;
    let mut normalized = Prices::new();
    for (model, tiers) in raw.unwrap_or_default() {
        let family = video_family(&model);
        if family.is_empty() {
            continue;
        }
        for (tier, value) in tiers.unwrap_or_default() {
            let value = value.unwrap_or(0.0);
            if value < 0.0 {
                continue;
            }
            let tier = match tier.trim().to_ascii_lowercase().as_str() {
                "480" | "480p" | "sd" => "480p",
                "720" | "720p" | "hd" => "720p",
                "1080" | "1080p" | "full_hd" | "full-hd" | "fhd" => "1080p",
                _ => continue,
            };
            normalized
                .entry(family.clone())
                .or_default()
                .insert(tier.into(), value);
        }
    }
    Ok(normalized)
}

pub(super) fn project(raw: &str, language: &str) -> Result<Value, ()> {
    let mut data: serde_json::Map<String, Value> = serde_json::from_str(raw).map_err(|_| ())?;
    let translations: Option<BTreeMap<String, Option<Translation>>> =
        serde_json::from_value(data.remove("i18n").ok_or(())?).map_err(|_| ())?;
    if let Some(translations) = translations.filter(|_| !language.is_empty()) {
        let primary = language
            .split_once('-')
            .map_or(language, |(primary, _)| primary);
        let translated = [language, primary].into_iter().find_map(|tag| {
            let canonical = canonical_locale(tag);
            translations.get(&canonical).or_else(|| {
                translations
                    .iter()
                    .find_map(|(key, value)| key.eq_ignore_ascii_case(&canonical).then_some(value))
            })
        });
        if let Some(Some(translated)) = translated {
            for (field, value) in [
                ("name", &translated.name),
                ("description", &translated.description),
            ] {
                if let Some(value) = value.as_ref().filter(|value| !value.is_empty()) {
                    data.insert(field.into(), Value::String(value.clone()));
                }
            }
        }
    }
    let prices = video_prices(data.remove("video_model_prices").ok_or(())?)?;
    if !prices.is_empty() {
        data.insert(
            "video_model_prices".into(),
            serde_json::to_value(prices).map_err(|_| ())?,
        );
    }
    let mappings: Option<Vec<Option<ReasoningMapping>>> =
        serde_json::from_value(data.remove("reasoning_effort_mappings").ok_or(())?)
            .map_err(|_| ())?;
    let mappings = mappings.map(|entries| {
        entries
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect::<Vec<_>>()
    });
    data.insert(
        "reasoning_effort_mappings".into(),
        serde_json::to_value(mappings).map_err(|_| ())?,
    );
    for key in ["created_at", "updated_at"] {
        let value = data.get_mut(key).ok_or(())?;
        let timestamp = value
            .as_str()
            .and_then(|s| s.strip_suffix("+00:00"))
            .ok_or(())?;
        *value = Value::String(format!("{timestamp}Z"));
    }
    // PostgreSQL writes nonfinite floats as JSON strings. Go may not encode
    // them as JSON numbers; fail rather than change the response type.
    const NUMERIC: [&str; 20] = [
        "rate_multiplier",
        "image_rate_multiplier",
        "batch_image_discount_multiplier",
        "batch_image_hold_multiplier",
        "video_rate_multiplier",
        "peak_rate_multiplier",
        "daily_limit_usd",
        "weekly_limit_usd",
        "monthly_limit_usd",
        "image_price_1k",
        "image_price_2k",
        "image_price_4k",
        "video_price_480p",
        "video_price_720p",
        "video_price_1080p",
        "web_search_price_per_call",
        "search_price_per_1k",
        "audio_realtime_price_per_min",
        "audio_tts_price_per_million_chars",
        "audio_stt_price_per_hour",
    ];
    if NUMERIC
        .into_iter()
        .any(|key| !data.get(key).is_some_and(|v| v.is_null() || v.is_number()))
    {
        return Err(());
    }
    Ok(Value::Object(data))
}
