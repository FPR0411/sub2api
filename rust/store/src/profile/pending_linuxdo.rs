//! Synthetic LinuxDo sessions only. Never use mock identities in an installation.
use super::{LocalStore, ProfileError, read_error};
use serde_json::{Value, json};

// Binding requires two explicit choices. A new login decision defaults each
// omitted choice to false. Never accept a caller-supplied URL or name.
#[derive(Default, Clone, Copy)]
pub struct LinuxDoFixtureChoice {
    pub adopt_name: bool,
    pub adopt_avatar: bool,
}

// Vue renders the avatar as an image. Never pass arbitrary schemes, credentials,
// ports, query parameters or off-site tracking URLs through this projection.
pub fn linuxdo_avatar_allowed(url: &str) -> bool {
    if url.len() > 2048 {
        return false;
    }
    [
        "https://linux.do/user_avatar/",
        "https://cdn.linux.do/user_avatar/",
    ]
    .iter()
    .any(|prefix| {
        url.strip_prefix(prefix).is_some_and(|tail| {
            tail.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            })
        })
    })
}

// Only a signed binding carries a target. Login resolves ownership from the
// provider triple, never from a user ID in the request or an upstream email.
#[derive(Clone, Copy)]
pub enum LinuxDoFixtureIntent {
    Bind(i64),
    Login,
}

/// For the isolated existing-account fixture only. The trusted caller must
/// have verified this exact password snapshot before acquiring a DB lease.
pub struct LinuxDoFixtureBindLogin<'a> {
    pub receipt: LinuxDoFixtureReceipt,
    pub token: &'a str,
    pub browser: &'a str,
    pub verified: &'a crate::identity::Identity,
    pub choice: LinuxDoFixtureChoice,
}

/// Internal input to the disposable fixture only. The caller must preflight
/// the same address, reserve its proof and hash the password before admission.
/// The address snapshot covers the blacklist, suffix list and domain switch.
pub struct LinuxDoFixtureSignup<'a> {
    pub receipt: LinuxDoFixtureReceipt,
    pub token: &'a str,
    pub browser: &'a str,
    pub email: &'a str,
    pub password_hash: &'a str,
    /// Form referral only. The original authorization owns the promo code.
    pub affiliate_code: Option<&'a str>,
    pub invitation: Option<crate::registration::Invitation<'a>>,
    pub quota: Option<crate::registration::DomainQuota>,
    pub address_policy: &'a crate::settings::SettingsValues,
    pub choice: LinuxDoFixtureChoice,
}

pub struct PendingLinuxDoFixture<'a> {
    pub intent: LinuxDoFixtureIntent,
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
    /// Serialize on the signed user for binding and the browser for login.
    /// A fresh statement sees any winner, even after it was logged out.
    pub async fn create_linuxdo_fixture_session(
        &self,
        input: PendingLinuxDoFixture<'_>,
    ) -> Result<LinuxDoFixtureReceipt, ProfileError> {
        let prepared = PreparedSession::new(input)?;
        self.identity_write(async move |tx| prepared.issue(tx).await)
            .await
    }
}

// Keep validation before admission, and issue on exactly one transaction.
struct PreparedSession<'a> {
    intent: LinuxDoFixtureIntent,
    browser: &'a str,
    token: &'a str,
    redirect: &'a str,
    promo: Option<&'a str>,
    subject: &'a str,
    compat: Option<&'a str>,
    claims: String,
}
impl<'a> PreparedSession<'a> {
    fn new(input: PendingLinuxDoFixture<'a>) -> Result<Self, ProfileError> {
        let PendingLinuxDoFixture {
            intent,
            browser,
            token,
            redirect,
            promo,
            claims,
        } = input;
        if std::env::var("SUB2API_LOCAL_DB_TESTS").as_deref() != Ok("1")
            || matches!(intent, LinuxDoFixtureIntent::Bind(id) if id <= 0)
        {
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
        let compat = claims.get("compat_email").and_then(Value::as_str);
        let claims = claims.to_string();
        if claims.len() > super::MAX_PROFILE_METADATA_BYTES {
            return Err(ProfileError::DataLimit);
        }
        Ok(Self {
            intent,
            browser,
            token,
            redirect,
            promo,
            subject,
            compat,
            claims,
        })
    }
    async fn issue(
        self,
        tx: &deadpool_postgres::Transaction<'_>,
    ) -> Result<LinuxDoFixtureReceipt, ProfileError> {
        let Self {
            intent,
            browser,
            token,
            redirect,
            promo,
            subject,
            compat,
            claims,
        } = self;
        let mut flow = json!({"completion_response":{"redirect":redirect}});
        if let Some(code) = promo.map(str::trim).filter(|s| !s.is_empty()) {
            flow["promo_code"] = code.into();
        }
        tx.batch_execute("SET LOCAL lock_timeout='500ms'")
            .await
            .map_err(read_error)?;
        let (signed_target, intent) = match intent {
            LinuxDoFixtureIntent::Bind(id) => (Some(id), "bind_current_user"),
            LinuxDoFixtureIntent::Login => (None, "login"),
        };
        // A choice with no target has no user lock. Serialize callbacks
        // for this browser even across a change of ownership or policy.
        if signed_target.is_none() {
            tx.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 2316))",
                &[&browser],
            )
            .await
            .map_err(read_error)?;
        }
        let (authority, target, resolved) = match lock_user(tx, signed_target, subject).await? {
            Some(user) => {
                let target = user.id;
                let user_version = user.version;
                let authority = if signed_target.is_some() {
                    Authority::Binding {
                        target,
                        user_version,
                    }
                } else {
                    let identity = lock_identity(tx, target, subject).await?;
                    Authority::Login {
                        target,
                        user_version,
                        identity,
                    }
                };
                (authority, Some(target), user.email)
            }
            None if signed_target.is_none() => {
                unlinked::suggest(tx, subject, compat, &mut flow).await?
            }
            None => return Err(ProfileError::Missing),
        };
        let flow = flow.to_string();
        // After an owner change the original browser must not be handed
        // a second login for the same subject, even after consumption.
        let inserted = tx.query_opt(
            "INSERT INTO public.pending_auth_sessions
                (session_token,intent,provider_type,provider_key,provider_subject,target_user_id,
                 browser_session_key,redirect_to,resolved_email,upstream_identity_claims,local_flow_state,
                 created_at,updated_at,expires_at)
             SELECT $1,$8::text,'linuxdo','linuxdo',$2,$3,$4,$5,
                     CASE WHEN $8::text='login' THEN $9::text ELSE ($6::text::jsonb)->>'email' END,
                     $6::text::jsonb,$7::text::jsonb,
                     statement_timestamp(),statement_timestamp(),statement_timestamp()+interval '15 minutes'
             WHERE NOT EXISTS (SELECT 1 FROM public.pending_auth_sessions
                               WHERE browser_session_key=$4 AND
                                 (target_user_id=$3 OR ($8::text='login' AND provider_type='linuxdo'
                                   AND provider_key='linuxdo' AND provider_subject=$2)))
             RETURNING id, xmin::text::bigint",
            &[&token, &subject, &target, &browser, &redirect, &claims, &flow, &intent, &resolved],
        ).await.map_err(read_error)?;
        let row = inserted.ok_or(ProfileError::IdentityConflict)?;
        Ok(LinuxDoFixtureReceipt {
            authority,
            session: row.try_get(0).map_err(read_error)?,
            session_version: row.try_get(1).map_err(read_error)?,
            issued: std::time::Instant::now(),
        })
    }
}

// A short-lived in-memory receipt, never a browser credential. PostgreSQL xmin
// is a conservative row-change detector, not an identity or a durable version.
#[derive(Clone, Copy, PartialEq)]
pub struct LinuxDoFixtureReceipt {
    authority: Authority,
    session: i64,
    session_version: i64,
    issued: std::time::Instant,
}

// Only a signed binding can bind, and only a pinned identity can log in.
// In particular a compatibility suggestion may have a target but neither right.
#[derive(Clone, Copy, PartialEq)]
enum Authority {
    Binding {
        target: i64,
        user_version: i64,
    },
    Login {
        target: i64,
        user_version: i64,
        identity: (i64, i64),
    },
    Choice(unlinked::Stamp),
}
#[path = "linuxdo_unlinked.rs"]
mod unlinked;

// Recheck the full key in a fresh statement after the user lock. Unbind and
// binding confirmation take the user before the identity; keep that order.
async fn lock_identity(
    tx: &deadpool_postgres::Transaction<'_>,
    target: i64,
    subject: &str,
) -> Result<(i64, i64), ProfileError> {
    let row = tx
        .query_opt(
            "SELECT id,xmin::text::bigint FROM public.auth_identities
             WHERE provider_type='linuxdo' AND provider_key='linuxdo'
               AND provider_subject=$1 AND user_id=$2 FOR UPDATE",
            &[&subject, &target],
        )
        .await
        .map_err(read_error)?
        .ok_or(ProfileError::IdentityConflict)?;
    Ok((
        row.try_get(0).map_err(read_error)?,
        row.try_get(1).map_err(read_error)?,
    ))
}

struct LockedUser {
    id: i64,
    version: i64,
    email: String,
}

async fn lock_user(
    tx: &deadpool_postgres::Transaction<'_>,
    signed_target: Option<i64>,
    subject: &str,
) -> Result<Option<LockedUser>, ProfileError> {
    // Check the actual connection inside the write transaction. COALESCE
    // short-circuits for binding, where the subject need not be linked yet.
    let row = tx.query_opt(
        "SELECT id,xmin::text::bigint,email,status FROM public.users
          WHERE id=COALESCE($1::bigint, (SELECT user_id FROM public.auth_identities
                     WHERE provider_type='linuxdo' AND provider_key='linuxdo' AND provider_subject=$2))
            AND deleted_at IS NULL AND ($1::bigint IS NULL OR status='active')
            AND email ~ '^rust-panel-[0-9]+-[0-9]+-[0-9]+@example[.]invalid$'
            AND current_database()='sub2api_rust_panel_test' AND current_user='postgres'
            AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
            AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations)=306
          FOR UPDATE",
        &[&signed_target, &subject],
    ).await.map_err(read_error)?;
    let Some(row) = row else { return Ok(None) };
    // Go findActiveUserByID trims and folds status (varchar(20)). Binding
    // keeps its existing exact active predicate in the query above.
    let status: &str = row.try_get(3).map_err(read_error)?;
    if !status.trim().eq_ignore_ascii_case("active") {
        return Err(ProfileError::InactiveOwner);
    }
    Ok(Some(LockedUser {
        id: row.try_get(0).map_err(read_error)?,
        version: row.try_get(1).map_err(read_error)?,
        email: row.try_get(2).map_err(read_error)?,
    }))
}

#[path = "linuxdo_login_check.rs"]
mod login_check;
#[path = "linuxdo_login_complete.rs"]
mod login_complete;

#[path = "linuxdo_confirm.rs"]
mod confirm;
