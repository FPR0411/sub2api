//! Bounded normalization for self-service avatar uploads.
use base64::{Engine, engine::general_purpose::STANDARD};
use image::{ImageReader, Rgb, RgbImage, codecs::jpeg::JpegEncoder, imageops::FilterType};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use sub2api_store::profile::{MAX_AVATAR_URL_BYTES, StoredAvatar};

const MAX_INLINE_BYTES: usize = 100 * 1024;
const TARGET_BYTES: usize = 20 * 1024;
const MAX_IMAGE_EDGE: u32 = 1024;

pub(super) enum AvatarError {
    Invalid,
    NotImage,
    TooLarge,
}

impl AvatarError {
    pub(super) fn details(&self) -> (&'static str, &'static str) {
        match self {
            Self::Invalid => (
                "AVATAR_INVALID",
                "avatar must be a valid image data URL or http(s) URL",
            ),
            Self::NotImage => ("AVATAR_NOT_IMAGE", "avatar content must be an image"),
            Self::TooLarge => ("AVATAR_TOO_LARGE", "avatar image must be 100KB or smaller"),
        }
    }
}

pub(super) fn normalize(raw: &str) -> Result<Option<StoredAvatar>, AvatarError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    if let Some(inline) = raw.strip_prefix("data:") {
        return normalize_inline(raw, inline).map(Some);
    }
    let valid_scheme = raw.split_once("://").is_some_and(|(scheme, rest)| {
        (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            && !rest.is_empty()
            && !rest.starts_with(['/', '\\'])
    });
    if !valid_scheme
        || raw.len() > MAX_AVATAR_URL_BYTES
        || raw.chars().any(|c| c.is_ascii_control())
        || !reqwest::Url::parse(raw).is_ok_and(|url| url.has_host())
    {
        return Err(AvatarError::Invalid);
    }
    Ok(Some(StoredAvatar {
        storage_provider: "remote_url".into(),
        storage_key: String::new(),
        url: raw.into(),
        content_type: String::new(),
        byte_size: 0,
        sha256: String::new(),
    }))
}

fn normalize_inline(raw: &str, inline: &str) -> Result<StoredAvatar, AvatarError> {
    let (meta, encoded) = inline.split_once(',').ok_or(AvatarError::Invalid)?;
    let meta = meta.trim();
    let (content_type, encoding) = meta.rsplit_once(';').ok_or(AvatarError::Invalid)?;
    if !encoding.eq_ignore_ascii_case("base64") {
        return Err(AvatarError::Invalid);
    }
    let content_type = content_type.trim();
    if !content_type
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("image/"))
    {
        return Err(AvatarError::NotImage);
    }
    if content_type.chars().count() > 100 || content_type.chars().any(|c| c.is_ascii_control()) {
        return Err(AvatarError::Invalid);
    }
    let encoded = encoded.trim().replace(['\r', '\n'], "");
    let decoded = STANDARD.decode(encoded).map_err(|_| AvatarError::Invalid)?;
    if decoded.len() > MAX_INLINE_BYTES {
        return Err(AvatarError::TooLarge);
    }
    let (decoded, content_type, url) = if decoded.len() > TARGET_BYTES {
        let jpeg = compress(&decoded)?;
        let url = format!("data:image/jpeg;base64,{}", STANDARD.encode(&jpeg));
        (jpeg, "image/jpeg", url)
    } else {
        (decoded, content_type, raw.to_owned())
    };
    if url.len() > MAX_AVATAR_URL_BYTES {
        return Err(AvatarError::TooLarge);
    }
    Ok(StoredAvatar {
        storage_provider: "inline".into(),
        storage_key: String::new(),
        url,
        content_type: content_type.into(),
        byte_size: decoded.len() as i64,
        sha256: format!("{:x}", Sha256::digest(&decoded)),
    })
}

fn compress(bytes: &[u8]) -> Result<Vec<u8>, AvatarError> {
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| AvatarError::Invalid)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_EDGE);
    limits.max_image_height = Some(MAX_IMAGE_EDGE);
    limits.max_alloc = Some(16 * 1024 * 1024);
    reader.limits(limits);
    let rgba = reader
        .decode()
        .map_err(|_| AvatarError::Invalid)?
        .into_rgba8();
    let rgb = RgbImage::from_fn(rgba.width(), rgba.height(), |x, y| {
        let [r, g, b, a] = rgba.get_pixel(x, y).0;
        let a = u16::from(a);
        Rgb([r, g, b].map(|channel| ((u16::from(channel) * a + 255 * (255 - a)) / 255) as u8))
    });
    for percentage in [100, 92, 84, 76, 68, 60, 52, 44, 36] {
        let width = (rgb.width() * percentage / 100).max(1);
        let height = (rgb.height() * percentage / 100).max(1);
        let resized = image::imageops::resize(&rgb, width, height, FilterType::CatmullRom);
        let mut jpeg = Vec::new();
        for quality in [88, 80, 72, 64, 56, 48, 40, 32] {
            jpeg.clear();
            JpegEncoder::new_with_quality(&mut jpeg, quality)
                .encode_image(&resized)
                .map_err(|_| AvatarError::Invalid)?;
            if jpeg.len() <= TARGET_BYTES {
                return Ok(jpeg);
            }
        }
    }
    Err(AvatarError::TooLarge)
}
