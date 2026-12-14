//! go-webauthn v0.17.4 Credential (JSONB) ↔ webauthn-rs-core 0.6.3.
//! Browser DOM buffers use base64url; Go encoding/json []byte uses padded base64.
//! This is a persistence codec, not a substitute for verifying the ceremony.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ciborium::value::Value as Cbor;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use webauthn_rs_core::proto::{
    AttestationFormat, AuthenticationResult, COSEKey, Credential, RegisteredExtensions,
    UserVerificationPolicy,
};

const MAX_ID: usize = 1023; // protocol/authenticator.go: maxCredentialIDLength
const MAX_COSE: usize = 4096;
const MAX_OBJECT: usize = 32 * 1024;
const MAX_CLIENT: usize = 8192;

fn bytes(value: &Value, limit: usize, browser: bool) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    if text.is_empty() || text.len() > limit.div_ceil(3) * 4 {
        return None;
    }
    let engine = if browser { URL_SAFE_NO_PAD } else { STANDARD };
    let result = engine.decode(text).ok()?;
    (result.len() <= limit).then_some(result)
}

// Read one item without reserializing it. The COSE_Key may be followed by
// authenticator extensions, which are *not* part of the credential public key.
fn next(input: &mut &[u8]) -> Option<Cbor> {
    ciborium::de::from_reader_with_recursion_limit(input, 8).ok()
}

fn key(raw: &[u8]) -> Option<COSEKey> {
    if raw.is_empty() || raw.len() > MAX_COSE {
        return None;
    }
    let mut rest = raw;
    let item = next(&mut rest)?;
    let labels = item.as_map()?;
    // serde_cbor's map alone could silently collapse duplicate COSE labels.
    if !rest.is_empty()
        || labels.len() > 16
        || labels.iter().enumerate().any(|(i, (label, _))| {
            label.as_integer().is_none() || labels[..i].iter().any(|(other, _)| other == label)
        })
    {
        return None;
    }
    let value: serde_cbor_2::Value = serde_cbor_2::from_slice(raw).ok()?;
    COSEKey::try_from(&value).ok()
}

struct Registration<'a> {
    fmt: &'a str,
    auth: &'a [u8],
    flags: u8,
    counter: u32,
    aaguid: &'a [u8],
    id: &'a [u8],
    cose: &'a [u8],
    kind: &'static str,
}

fn object(mut raw: &[u8]) -> Option<Cbor> {
    let item = next(&mut raw)?;
    raw.is_empty().then_some(item)
}

fn registration(item: &Cbor) -> Option<Registration<'_>> {
    let map = item.as_map()?;
    let field = |name: &str| {
        let mut values = map.iter().filter(|(k, _)| k.as_text() == Some(name));
        let (_, value) = values.next()?;
        values.next().is_none().then_some(value)
    };
    let fmt = field("fmt")?.as_text()?;
    let stmt = field("attStmt")?.as_map()?;
    // The caller has already verified this attestation with webauthn-rs.
    // The Go record distinguishes metadata type from wire format since v0.17.
    let kind = match fmt {
        "none" if stmt.is_empty() => "none",
        "packed" if stmt.iter().any(|(k, _)| k.as_text() == Some("x5c")) => "basic_full",
        "packed" if !stmt.iter().any(|(k, _)| k.as_text() == Some("ecdaaKeyId")) => {
            "basic_surrogate"
        }
        "fido-u2f" | "android-key" | "android-safetynet" => "basic_full",
        "apple" => "anonca",
        "tpm" => "attca",
        _ => return None,
    };
    let auth = field("authData")?.as_bytes()?.as_slice();
    let flags = *auth.get(32)?;
    if flags & 0x45 != 0x45 || flags & 0x18 == 0x10 {
        // require AT, UV, UP; BS implies BE
        return None;
    }
    let counter = u32::from_be_bytes(auth.get(33..37)?.try_into().ok()?);
    let aaguid = auth.get(37..53)?;
    let size = usize::from(u16::from_be_bytes(auth.get(53..55)?.try_into().ok()?));
    if !(1..=MAX_ID).contains(&size) {
        return None;
    }
    let id = auth.get(55..55 + size)?;
    let tail = auth.get(55 + size..)?;
    let mut rest = tail;
    if flags & 0x80 != 0 {
        next(&mut rest)?.as_map()?;
        object(rest)?.as_map()?;
    } else {
        rest = &[];
    }
    let cose = &tail[..tail.len() - rest.len()];
    Some(Registration {
        fmt,
        auth,
        flags,
        counter,
        aaguid,
        id,
        cose,
        kind,
    })
}

fn transports(value: &Value) -> Option<&[Value]> {
    if value.is_null() {
        return Some(&[]);
    }
    let items = value.as_array()?;
    (items.len() <= 16
        && items
            .iter()
            .all(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 32)))
    .then_some(items.as_slice())
}

/// `raw` is the original PublicKeyCredential, not the surrounding API body.
pub(super) fn encode(cred: &Credential, raw: &Value) -> Option<Value> {
    let response = &raw["response"];
    let client = bytes(&response["clientDataJSON"], MAX_CLIENT, true)?;
    let att = bytes(&response["attestationObject"], MAX_OBJECT, true)?;
    let item = object(&att)?;
    let reg = registration(&item)?;
    if raw["type"] != "public-key"
        || raw["id"] != raw["rawId"]
        || bytes(&raw["rawId"], MAX_ID, true)? != reg.id
        || cred.cred_id != reg.id
        || !cred.user_verified
        || cred.counter != reg.counter
        || cred.backup_eligible != (reg.flags & 8 != 0)
        || cred.backup_state != (reg.flags & 16 != 0)
        || cred.attestation_format != AttestationFormat::try_from(reg.fmt).ok()?
        || cred.cred != key(reg.cose)?
    {
        return None;
    }
    let mut data = json!({
        "id":STANDARD.encode(reg.id), "publicKey":STANDARD.encode(reg.cose),
        "attestationType":reg.kind, "attestationFormat":reg.fmt,
        "flags":{"userPresent":true,"userVerified":true,"backupEligible":cred.backup_eligible,"backupState":cred.backup_state},
        "authenticator":{"AAGUID":STANDARD.encode(reg.aaguid)},
        "attestation":{"clientDataJSON":STANDARD.encode(&client),"clientDataHash":STANDARD.encode(Sha256::digest(&client)),"object":STANDARD.encode(&att)}
    });
    if reg.counter != 0 {
        data["authenticator"]["signCount"] = reg.counter.into();
    }
    if let Some(attachment @ ("platform" | "cross-platform")) =
        raw["authenticatorAttachment"].as_str()
    {
        data["authenticator"]["attachment"] = attachment.into();
    }
    // core intentionally drops hints on fmt=none; Go retains browser hints.
    let hints = transports(&response["transports"])?;
    if !hints.is_empty() {
        data["transport"] = Value::Array(hints.to_vec());
    }
    if !response["authenticatorData"].is_null() {
        let auth = bytes(&response["authenticatorData"], MAX_OBJECT, true)?;
        if auth != reg.auth {
            return None;
        }
        data["attestation"]["authenticatorData"] = STANDARD.encode(auth).into();
    }
    if !response["publicKeyAlgorithm"].is_null() {
        let alg = response["publicKeyAlgorithm"].as_i64()?;
        if alg != 0 {
            if alg != cred.cred.type_ as i64 {
                return None;
            }
            data["attestation"]["publicKeyAlgorithm"] = alg.into();
        }
    }
    Some(data)
}

/// The lookup layer must also match cred_id to the indexed DB credential_id,
/// the assertion rawId, and the account selected by its userHandle.
pub(super) fn decode(data: &Value) -> Option<Credential> {
    let cred_id = bytes(&data["id"], MAX_ID, false)?;
    let cose = bytes(&data["publicKey"], MAX_COSE, false)?;
    let cred = key(&cose)?;
    let flags = &data["flags"];
    let backup_eligible = flags["backupEligible"].as_bool()?;
    let backup_state = flags["backupState"].as_bool()?;
    if flags["userPresent"] != true
        || flags["userVerified"] != true
        || (backup_state && !backup_eligible)
    {
        return None;
    }
    let auth = data["authenticator"].as_object()?;
    let counter = match auth.get("signCount") {
        None => 0,
        Some(v) => u32::try_from(v.as_u64()?).ok()?,
    };
    if auth.get("cloneWarning").is_some_and(|v| v != false) {
        return None;
    }
    // Older go-webauthn records stored fmt in attestationType instead.
    let fmt = data
        .get("attestationFormat")
        .or_else(|| data.get("attestationType"))?
        .as_str()?;
    let attestation_format = AttestationFormat::try_from(fmt).ok()?;
    let att = &data["attestation"];
    if !att["object"].is_null() {
        let raw = bytes(&att["object"], MAX_OBJECT, false)?;
        let item = object(&raw)?;
        let reg = registration(&item)?;
        // Go canonicalizes the COSE map, so compare validated keys, not map order.
        if reg.id != cred_id
            || reg.fmt != fmt
            || reg.counter > counter
            || backup_eligible != (reg.flags & 8 != 0)
            || key(reg.cose)? != cred
            || (auth.contains_key("AAGUID") && bytes(&auth["AAGUID"], 16, false)? != reg.aaguid)
            || (!att["authenticatorData"].is_null()
                && bytes(&att["authenticatorData"], MAX_OBJECT, false)? != reg.auth)
        {
            return None;
        }
    }
    let hints = transports(&data["transport"])?;
    let transports = if hints.is_empty() {
        None
    } else {
        Some(serde_json::from_value(data["transport"].clone()).ok()?)
    };
    Some(Credential {
        cred_id,
        cred,
        counter,
        transports,
        user_verified: true,
        backup_eligible,
        backup_state,
        registration_policy: UserVerificationPolicy::Required,
        extensions: RegisteredExtensions::none(),
        // A stored Go attestation is not a newly verified Rust certificate chain.
        attestation: Default::default(),
        attestation_format,
    })
}

pub(super) fn update(data: &Value, result: &AuthenticationResult) -> Option<Value> {
    let previous = decode(data)?;
    let count = result.counter();
    if result.cred_id() != &previous.cred_id
        || !result.user_verified()
        || previous.backup_eligible != result.backup_eligible()
        || (result.backup_state() && !result.backup_eligible())
        || (previous.counter != 0 && count <= previous.counter)
    {
        return None;
    }
    // Only update mutable assertion fields. In particular, don't rewrite the
    // registration attestation or drop keys added by a newer Go deployment.
    let mut updated = data.clone();
    if count != 0 {
        updated["authenticator"]["signCount"] = count.into();
    }
    updated["flags"]["backupState"] = result.backup_state().into();
    Some(updated)
}
