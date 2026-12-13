//! LinuxDo identity claims for the pending flow, not a verified local email.
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[derive(Serialize)]
pub(crate) struct Claims {
    subject: String,
    email: String,
    username: String,
    suggested_display_name: String,
    suggested_avatar_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    compat_email: Option<String>,
}

// Serde's derived struct deserializer also accepts positional arrays. An
// identity must come from named fields, even in a nested `user` document.
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct MapOnly<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for MapOnly<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(MapOnly(std::marker::PhantomData))
    }
}

// Only deserialize the default Go paths. Never copy arbitrary provider fields
// (including tokens) into the pending claims. Derived structs reject duplicate keys.
#[derive(Deserialize)]
struct Profile {
    sub: Option<Value>,
    id: Option<Value>,
    user_id: Option<Value>,
    uid: Option<Value>,
    username: Option<String>,
    preferred_username: Option<String>,
    name: Option<String>,
    nickname: Option<String>,
    display_name: Option<String>,
    email: Option<String>,
    avatar_url: Option<String>,
    avatar: Option<String>,
    picture: Option<String>,
    profile_image_url: Option<String>,
    user: Option<Object<User>>,
    data: Option<Object<Contact>>,
    attributes: Option<Object<Contact>>,
    error: Option<serde::de::IgnoredAny>,
}
#[derive(Default, Deserialize)]
struct User {
    id: Option<Value>,
    username: Option<String>,
    name: Option<String>,
    email: Option<String>,
    avatar: Option<String>,
    avatar_url: Option<String>,
}
#[derive(Deserialize)]
struct Contact {
    email: Option<String>,
}
fn first<'a>(values: impl IntoIterator<Item = &'a Option<String>>) -> Option<&'a str> {
    values
        .into_iter()
        .filter_map(Option::as_deref)
        .map(str::trim)
        .find(|s| !s.is_empty())
}
fn subject(values: [Option<Value>; 5]) -> Option<String> {
    for value in values.into_iter().flatten() {
        let id = match value {
            Value::String(s) if s.trim().is_empty() => continue,
            Value::String(s) => s.trim().to_owned(),
            Value::Number(n) => n.as_u64()?.to_string(),
            _ => return None,
        };
        // Stop on the first non-empty path even if it is invalid.
        return (id.len() <= 64 - "linuxdo-".len()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        .then_some(id);
    }
    None
}
pub(super) fn parse(body: &[u8]) -> Option<Claims> {
    let Object(p): Object<Profile> = serde_json::from_slice(body).ok()?;
    if p.error.is_some() {
        return None;
    }
    let u = p.user.map(|Object(user)| user).unwrap_or_default();
    let subject = subject([p.sub, p.id, p.user_id, p.uid, u.id])?;
    let email = format!("linuxdo-{subject}@linuxdo-connect.invalid");
    let compat_email = first([
        &p.email,
        &u.email,
        &p.data.and_then(|Object(d)| d.email),
        &p.attributes.and_then(|Object(a)| a.email),
    ])
    .filter(|s| !s.eq_ignore_ascii_case(&email))
    .map(str::to_owned);
    let username = first([
        &p.username,
        &p.preferred_username,
        &p.name,
        &u.username,
        &u.name,
    ])
    .map_or_else(|| format!("linuxdo_{subject}"), str::to_owned);
    let suggested_display_name =
        first([&p.name, &p.nickname, &p.display_name, &u.name, &u.username])
            .unwrap_or(&username)
            .to_owned();
    let suggested_avatar_url = first([
        &p.avatar_url,
        &p.avatar,
        &p.picture,
        &p.profile_image_url,
        &u.avatar,
        &u.avatar_url,
    ])
    .unwrap_or_default()
    .to_owned();
    // JSONB cannot store U+0000. Check only selected upstream fields;
    // the subject alphabet also covers the derived email.
    if [
        username.as_str(),
        &suggested_display_name,
        &suggested_avatar_url,
        compat_email.as_deref().unwrap_or_default(),
    ]
    .iter()
    .any(|s| s.contains('\0'))
    {
        return None;
    }
    Some(Claims {
        subject,
        email,
        username,
        suggested_display_name,
        suggested_avatar_url,
        compat_email,
    })
}

#[cfg(test)]
mod tests {
    use super::parse;
    use serde_json::json;
    #[test]
    fn upstream_email_is_metadata_never_the_identity() {
        let mut emails = Vec::new();
        for id in ["Ab-123_x", "Other"] {
            let body = json!({"sub":format!(" {id} "),"id":9,"email":" existing@example.invalid ","username":" handle ","name":" Visible ","avatar_url":"https://example.invalid/a","access_token":"omit","ignored":"omit"});
            let c = parse(&serde_json::to_vec(&body).unwrap()).expect("valid LinuxDo identity");
            let email = format!("linuxdo-{id}@linuxdo-connect.invalid");
            assert_eq!(
                serde_json::to_value(&c).unwrap(),
                json!({"subject":id,"username":"handle","email":email,"compat_email":"existing@example.invalid","suggested_display_name":"Visible","suggested_avatar_url":"https://example.invalid/a"})
            );
            emails.push(email);
        }
        assert_ne!(emails[0], emails[1]);
    }
    #[test]
    fn nested_subjects_and_overlapping_suggestions_follow_go_priority() {
        let body = br#"{
            "sub":" ","user":{"id":9007199254740993,"name":" Nested ",
            "username":"local","avatar":"img","email":"provider@example.invalid"},
            "data":{"email":"ignored@example.invalid"}
        }"#;
        let c = parse(body).expect("nested numeric subject");
        assert_eq!(c.subject, "9007199254740993");
        assert_eq!(c.username, "local");
        assert_eq!(c.suggested_display_name, "Nested");
        assert_eq!(c.suggested_avatar_url, "img");
        assert_eq!(c.compat_email.as_deref(), Some("provider@example.invalid"));
        let body = br#"{
            "user_id":8,"uid":"9","name":"shown","preferred_username":"handle",
            "picture":"pic","data":{"email":"data@example.invalid"}
        }"#;
        let c = parse(body).unwrap();
        assert_eq!(c.subject, "8");
        assert_eq!(c.username, "handle");
        assert_eq!(c.suggested_display_name, "shown");
        assert_eq!(c.suggested_avatar_url, "pic");
        assert_eq!(c.compat_email.as_deref(), Some("data@example.invalid"));
    }
    #[test]
    fn missing_profile_fields_have_stable_fallbacks() {
        for body in [
            r#"{"uid":"001"}"#,
            r#"{"id":"001","attributes":{"email":"LINUXDO-001@LINUXDO-CONNECT.INVALID"}}"#,
        ] {
            let c = parse(body.as_bytes()).expect("identity without contact data");
            assert_eq!(
                serde_json::to_value(c).unwrap(),
                json!({"subject":"001","email":"linuxdo-001@linuxdo-connect.invalid","username":"linuxdo_001","suggested_display_name":"linuxdo_001","suggested_avatar_url":""})
            );
        }
    }
    #[test]
    fn array_positions_do_not_define_a_linuxdo_identity() {
        assert!(parse(br#"{"user":[42,null,null,null,null,null]}"#).is_none());
        assert!(parse(br#"{"id":"ok","data":["ignored@example.invalid"]}"#).is_none());
        let mut array = vec![serde_json::Value::Null; 18];
        array[0] = json!(123);
        assert!(parse(&serde_json::to_vec(&array).unwrap()).is_none());
    }
    #[test]
    fn mapped_strings_must_be_representable_in_postgres_jsonb() {
        for key in ["username", "name", "email", "avatar"] {
            let body = json!({"id":1,(key):"fixture\0value"});
            assert!(
                parse(&serde_json::to_vec(&body).unwrap()).is_none(),
                "nul in {key}"
            );
        }
    }
    #[test]
    fn malformed_priority_id_cannot_select_another_account() {
        for id in [
            json!(true),
            json!(1.5),
            json!(-1),
            json!({}),
            json!([]),
            json!("x@y"),
            json!("a.b"),
            json!("X".repeat(57)),
            json!("\u{00e9}"),
        ] {
            let v = json!({"sub":id,"id":1234});
            assert!(parse(&serde_json::to_vec(&v).unwrap()).is_none());
        }
        assert!(parse(br#"{"user":{"id":1,"id":2}}"#).is_none());
        assert!(parse(br#"{"id":42,"error":"denied"}"#).is_none());
    }
}
