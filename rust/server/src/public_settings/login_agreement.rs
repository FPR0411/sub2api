//! Public agreement documents, normalized according to the upstream service.
use sha2::{Digest, Sha256};
use std::collections::HashSet;

#[derive(Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub(super) struct Document {
    id: String,
    title: String,
    content_md: String,
}

fn defaults() -> Vec<Document> {
    [
        ("terms", "服务条款"),
        ("usage-policy", "使用政策"),
        ("supported-regions", "支持的国家和地区"),
        ("service-specific-terms", "服务特定条款"),
    ]
    .into_iter()
    .map(|(id, title)| Document {
        id: id.into(),
        title: title.into(),
        content_md: String::new(),
    })
    .collect()
}

fn normalized_id(raw: &str) -> String {
    let mut result = String::new();
    let mut last_separator = false;
    for ch in raw.trim().to_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            result.push(ch);
            last_separator = false;
        } else if matches!(ch, '-' | '_' | ' ' | '.' | '/') && !last_separator && !result.is_empty()
        {
            result.push(if ch == '_' { '_' } else { '-' });
            last_separator = true;
        }
    }
    result.trim_matches(['-', '_']).to_owned()
}

pub(super) fn parse(raw: &str) -> Vec<Document> {
    let Ok(docs) = serde_json::from_str::<Vec<Document>>(raw) else {
        return defaults();
    };
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for (index, doc) in docs.into_iter().enumerate() {
        let title = doc.title.trim().to_owned();
        let content_md = doc.content_md.trim().to_owned();
        if title.is_empty() && content_md.is_empty() {
            continue;
        }
        let mut id = normalized_id(&doc.id);
        if id.is_empty() {
            let digest = Sha256::digest(format!("{index}:{title}:{content_md}").as_bytes());
            id = format!("{digest:x}")[..12].to_owned();
        }
        let base = id.clone();
        let mut suffix = 2;
        while seen.contains(&id) {
            id = format!("{base}-{suffix}");
            suffix += 1;
        }
        seen.insert(id.clone());
        result.push(Document {
            id,
            title,
            content_md,
        });
    }
    if result.is_empty() {
        defaults()
    } else {
        result
    }
}

/// Go's encoding/json uses HTML escaping in hash input; preserve it exactly.
pub(super) fn revision(updated_at: &str, docs: &[Document]) -> String {
    #[derive(serde::Serialize)]
    struct Payload<'a> {
        updated_at: &'a str,
        documents: &'a [Document],
    }
    let json = serde_json::to_string(&Payload {
        updated_at: updated_at.trim(),
        documents: docs,
    })
    .expect("agreement DTO is serializable")
    .replace('&', "\\u0026")
    .replace('<', "\\u003c")
    .replace('>', "\\u003e")
    .replace('\u{2028}', "\\u2028")
    .replace('\u{2029}', "\\u2029");
    let digest = Sha256::digest(json.as_bytes());
    format!("{digest:x}")[..16].to_owned()
}
