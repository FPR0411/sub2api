//! Synthetic LinuxDo sessions only. Never use mock identities in an installation.
use super::{LocalStore, ProfileError, read_error};
use serde_json::{Value, json};

pub struct PendingLinuxDoFixture<'a> {
    pub target: i64,
    pub browser: &'a str,
    pub token: &'a str,
    pub redirect: &'a str,
    pub promo: Option<&'a str>,
    pub claims: &'a Value,
}

// Keep the storage boundary narrow even if a caller bypasses the HTTP mapper.
fn valid_claims(claims: &Value) -> bool {
    const REQUIRED: [&str; 5] = [
        "email",
        "subject",
        "username",
        "suggested_display_name",
        "suggested_avatar_url",
    ];
    let Some(fields) = claims.as_object() else {
        return false;
    };
    let allowed_count = REQUIRED.len() + usize::from(fields.contains_key("compat_email"));
    fields.len() == allowed_count
        && REQUIRED.iter().all(|key| fields.contains_key(*key))
        && fields.values().all(|v| {
            v.as_str()
                .is_some_and(|s| s.len() <= super::MAX_PROFILE_METADATA_BYTES && !s.contains('\0'))
        })
}

impl LocalStore {
    /// Serialize on the active synthetic user. A fresh statement then sees any
    /// previous winner, including a row consumed by the logout handler.
    pub async fn create_linuxdo_fixture_session(
        &self,
        input: PendingLinuxDoFixture<'_>,
    ) -> Result<(), ProfileError> {
        let PendingLinuxDoFixture {
            target,
            browser,
            token,
            redirect,
            promo,
            claims,
        } = input;
        if std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1") || target <= 0 {
            return Err(ProfileError::Missing);
        }
        if !valid_claims(claims) {
            return Err(ProfileError::InvalidProvider);
        }
        let subject = claims["subject"]
            .as_str()
            .ok_or(ProfileError::InvalidProvider)?;
        if subject.is_empty()
            || subject.len() > 56
            || !subject
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || claims["email"] != format!("linuxdo-{subject}@linuxdo-connect.invalid")
            || browser.len() != 43
            || !browser
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || token.len() != 48
            || !token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProfileError::InvalidProvider);
        }
        if redirect.len() > 2048
            || !redirect.starts_with('/')
            || redirect.starts_with("//")
            || redirect.contains("://")
            || redirect.contains('\\')
            || redirect.chars().any(char::is_control)
            || promo.is_some_and(|v| v.len() > 2048 || v.contains('\0'))
        {
            return Err(ProfileError::DataLimit);
        }
        let claims = claims.to_string();
        if claims.len() > super::MAX_PROFILE_METADATA_BYTES {
            return Err(ProfileError::DataLimit);
        }
        let mut flow = json!({"completion_response":{"redirect":redirect}});
        if let Some(code) = promo.map(str::trim).filter(|s| !s.is_empty()) {
            flow["promo_code"] = code.into();
        }
        let flow = flow.to_string();
        self.identity_write(async |tx| {
            tx.batch_execute("SET LOCAL lock_timeout='500ms'")
                .await
                .map_err(read_error)?;
            // Check the actual connection inside the write transaction, not
            // only the configured DSN. Never lock a non-fixture user.
            let user = tx.query_opt(
                "SELECT id FROM public.users WHERE id=$1 AND status='active' AND deleted_at IS NULL
                   AND email ~ '^rust-panel-[0-9]+-[0-9]+-[0-9]+@example[.]invalid$'
                   AND current_database()='sub2api_rust_panel_test' AND current_user='postgres'
                   AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
                   AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations)=306
                 FOR UPDATE",
                &[&target],
            ).await.map_err(read_error)?;
            if user.is_none() {
                return Err(ProfileError::Missing);
            }
            let inserted = tx.execute(
                "INSERT INTO public.pending_auth_sessions
                    (session_token,intent,provider_type,provider_key,provider_subject,target_user_id,
                     browser_session_key,redirect_to,resolved_email,upstream_identity_claims,local_flow_state,
                     created_at,updated_at,expires_at)
                 SELECT $1,'bind_current_user','linuxdo','linuxdo',$2,$3,$4,$5,
                        ($6::text::jsonb)->>'email',$6::text::jsonb,$7::text::jsonb,
                        statement_timestamp(),statement_timestamp(),statement_timestamp()+interval '15 minutes'
                 WHERE NOT EXISTS (SELECT 1 FROM public.pending_auth_sessions
                                   WHERE target_user_id=$3 AND browser_session_key=$4)",
                &[&token, &subject, &target, &browser, &redirect, &claims, &flow],
            ).await.map_err(read_error)?;
            if inserted != 1 {
                return Err(ProfileError::IdentityConflict);
            }
            Ok(())
        }).await
    }
}
