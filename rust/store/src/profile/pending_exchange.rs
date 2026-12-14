//! Bounded browser preflight and policy-driven account selection. Neither
//! operation consumes a session or authorizes account creation.
use super::{LocalStore, ProfileError, pending_logout::GO_SPACE, read_error};
use crate::{database_error, registration::RegistrationError};

/// Advisory only: even a matching snapshot is never authority to bind or sign in.
/// A future consumer must lock the row and repeat all checks in its transaction.
pub enum PendingExchange {
    NotFound,
    Consumed,
    Expired,
    BrowserMismatch,
    InvalidCompletion,
    InvalidRegistration,
    RegistrationContext,
    RegistrationStatus(serde_json::Value),
    BrowserContext,
    Suggestion {
        redirect: String,
        display_name: String,
        avatar: String,
    },
    // The issuing mock alone may inspect an existing-identity login. Even the
    // eligible outcome is advisory; never issue credentials from a snapshot.
    LoginEligible,
    AccountChoice {
        fields: serde_json::Value,
        display_name: String,
        avatar: String,
    },
    LoginUserNotFound,
    LoginInactive,
    LoginAdminOnly,
    Unavailable,
    Unsupported,
}

enum Inspection {
    Browser,
    Registration,
    Completion,
    Exchange { suggestion: bool },
}

impl LocalStore {
    /// Bind-login reads the browser session before considering a password.
    /// A target is allowed; neither a registration step nor a completion
    /// payload is required. BrowserContext is never proof of user identity.
    pub async fn inspect_pending_browser(
        &self,
        token: &str,
        browser: &str,
    ) -> Result<PendingExchange, RegistrationError> {
        self.pending_context(token, browser, Inspection::Browser)
            .await
    }

    pub async fn inspect_pending_exchange(
        &self,
        token: &str,
        browser: &str,
        request_suggestion: bool,
    ) -> Result<PendingExchange, RegistrationError> {
        self.pending_context(
            token,
            browser,
            Inspection::Exchange {
                suggestion: request_suggestion,
            },
        )
        .await
    }

    /// Session and intent only. This never searches for the submitted address.
    pub async fn inspect_pending_registration(
        &self,
        token: &str,
        browser: &str,
    ) -> Result<PendingExchange, RegistrationError> {
        self.pending_context(token, browser, Inspection::Registration)
            .await
    }

    async fn pending_context(
        &self,
        token: &str,
        browser: &str,
        inspection: Inspection,
    ) -> Result<PendingExchange, RegistrationError> {
        self.checked_context(token, browser, inspection, None)
            .await
            .map(|v| v.unwrap_or(PendingExchange::Unsupported))
    }

    /// None means a valid browser session belongs to another provider. Other
    /// errors retain the generic preflight's precedence and cookie handling.
    pub async fn inspect_provider_pending_browser(
        &self,
        token: &str,
        browser: &str,
        provider: &str,
    ) -> Result<Option<PendingExchange>, RegistrationError> {
        self.checked_context(token, browser, Inspection::Browser, Some(provider))
            .await
    }

    /// As above, but registration intent and step must also pass first.
    pub async fn inspect_provider_pending_registration(
        &self,
        token: &str,
        browser: &str,
        provider: &str,
    ) -> Result<Option<PendingExchange>, RegistrationError> {
        self.checked_context(token, browser, Inspection::Registration, Some(provider))
            .await
    }

    /// Read the allowed status fields in the same snapshot as browser and intent checks.
    pub async fn inspect_provider_completion(
        &self,
        token: &str,
        browser: &str,
        provider: &str,
    ) -> Result<Option<PendingExchange>, RegistrationError> {
        self.checked_context(token, browser, Inspection::Completion, Some(provider))
            .await
    }

    /// Only the legacy invitation routes may introduce a chooser. A competing
    /// writer can finish first. Always read the resulting status again.
    pub async fn advance_registration_choice(
        &self,
        token: &str,
        browser: &str,
        provider: &str,
    ) -> Result<(), ProfileError> {
        if !matches!(provider, "linuxdo" | "wechat" | "oidc" | "dingtalk") {
            return Err(ProfileError::InvalidProvider);
        }
        let (token, browser) = (token.trim(), browser.trim());
        if [token, browser]
            .iter()
            .any(|s| s.is_empty() || s.len() > 4096 || s.contains('\0'))
        {
            return Err(ProfileError::Missing);
        }
        self.identity_write(async |tx| {
            tx.batch_execute("SET LOCAL lock_timeout='500ms'").await.map_err(read_error)?;
            let row = tx.query_opt(
                "SELECT id FROM public.pending_auth_sessions WHERE session_token=$1
                 AND btrim(browser_session_key,$3)=$2 AND octet_length(browser_session_key)<=4096
                 AND lower(btrim(provider_type,$3))=$4 AND btrim(intent,$3)='login'
                 AND consumed_at IS NULL AND target_user_id IS NULL
                 AND pg_column_size(local_flow_state)<=65536 AND octet_length(local_flow_state::text)<=65536
                 AND jsonb_typeof(local_flow_state)='object'
                 AND coalesce(jsonb_typeof(local_flow_state->'completion_response'),'object')='object'
                 AND coalesce(btrim(local_flow_state#>>'{completion_response,step}',$3),'')=''
                 AND octet_length(resolved_email)<=320 AND octet_length(redirect_to)<=2048
                 FOR UPDATE", &[&token,&browser,&GO_SPACE,&provider]
            ).await.map_err(read_error)?;
            let Some(row) = row else { return Ok(()); };
            let id:i64 = row.try_get(0).map_err(read_error)?;
            // A new statement after the lock wait rechecks both deadlines. Preserve
            // unrelated fields and strip the four credential fields just as Go does.
            tx.execute(r#"WITH policy AS (
                SELECT coalesce(bool_or(value='true') FILTER (WHERE key='force_email_on_third_party_signup'),false) AS forced,
                       coalesce(bool_or(value='true') FILTER (WHERE key='email_verify_enabled'),false) AS verify
                FROM public.settings WHERE key IN ('force_email_on_third_party_signup','email_verify_enabled')
            ), source AS (
                SELECT s.id, btrim(resolved_email,$2) AS email, redirect_to,
                       coalesce(local_flow_state->'completion_response','{}'::jsonb) -
                         ARRAY['access_token','refresh_token','expires_in','token_type']::text[] AS prior,
                       forced FROM public.pending_auth_sessions s CROSS JOIN policy
                WHERE s.id=$1 AND (forced OR verify)
            ) UPDATE public.pending_auth_sessions s SET
                intent='login',resolved_email=c.email,updated_at=statement_timestamp(),
                local_flow_state=jsonb_set(s.local_flow_state,'{completion_response}',
                  jsonb_strip_nulls(jsonb_build_object('email',nullif(c.email,''),'resolved_email',nullif(c.email,''),
                    'redirect',nullif(c.redirect_to,''),'choice_reason',CASE WHEN c.forced THEN 'force_email_on_signup' ELSE 'email_verification_required' END))
                  || c.prior || jsonb_build_object('step','choose_account_action_required',
                     'adoption_required',true,'create_account_allowed',true,'force_email_on_signup',c.forced))
                FROM source c WHERE s.id=c.id AND s.expires_at>=statement_timestamp()
                  AND (s.completion_code_expires_at IS NULL OR s.completion_code_expires_at>=statement_timestamp())"#,
                &[&id,&GO_SPACE]).await.map_err(read_error)?;
            Ok(())
        }).await
    }

    async fn checked_context(
        &self,
        token: &str,
        browser: &str,
        inspection: Inspection,
        provider: Option<&str>,
    ) -> Result<Option<PendingExchange>, RegistrationError> {
        let token = token.trim();
        let browser = browser.trim();
        if token.is_empty() || token.len() > 4096 || token.contains('\0') {
            return Ok(Some(PendingExchange::NotFound));
        }
        if browser.is_empty() || browser.len() > 4096 || browser.contains('\0') {
            return Ok(Some(PendingExchange::BrowserMismatch));
        }
        self.registration_read(async |tx| {
            let row = tx
                .query_opt(
                    include_str!("pending_exchange.sql"),
                    &[
                        &token,
                        &browser,
                        &GO_SPACE,
                        &matches!(inspection, Inspection::Exchange { suggestion: true }),
                        &matches!(
                            inspection,
                            Inspection::Registration | Inspection::Completion
                        ),
                        &matches!(inspection, Inspection::Browser),
                        &provider,
                        &matches!(inspection, Inspection::Completion),
                    ],
                )
                .await
                .map_err(database_error)?;
            let Some(row) = row else {
                return Ok(Some(PendingExchange::NotFound));
            };
            Ok(Some(
                match row.try_get::<_, &str>(0).map_err(database_error)? {
                    "provider_mismatch" => return Ok(None),
                    "consumed" => PendingExchange::Consumed,
                    "expired" => PendingExchange::Expired,
                    "mismatch" => PendingExchange::BrowserMismatch,
                    "chooser" | "status" | "registration"
                        if matches!(
                            inspection,
                            Inspection::Completion | Inspection::Exchange { .. }
                        ) =>
                    {
                        let raw: Option<String> = row.try_get(4).map_err(database_error)?;
                        match raw.as_deref().and_then(|s| serde_json::from_str(s).ok()) {
                            Some(fields) => PendingExchange::RegistrationStatus(fields),
                            None => PendingExchange::Unsupported,
                        }
                    }
                    "registration" => PendingExchange::RegistrationContext,
                    "browser" => PendingExchange::BrowserContext,
                    "invalid_registration" => PendingExchange::InvalidRegistration,
                    "invalid" => PendingExchange::InvalidCompletion,
                    "candidate" => {
                        let redirect: Option<String> = row.try_get(1).map_err(database_error)?;
                        let display_name: Option<String> =
                            row.try_get(2).map_err(database_error)?;
                        let avatar: Option<String> = row.try_get(3).map_err(database_error)?;
                        match (redirect, display_name, avatar) {
                            (Some(redirect), Some(display_name), Some(avatar)) => {
                                PendingExchange::Suggestion {
                                    redirect,
                                    display_name,
                                    avatar,
                                }
                            }
                            _ => PendingExchange::Unsupported,
                        }
                    }
                    _ => PendingExchange::Unsupported,
                },
            ))
        })
        .await
    }
}
