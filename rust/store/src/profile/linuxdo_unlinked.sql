-- One statement for the callback (no session id) and the read-only exchange.
-- Recompute the suggestion from current policy and active, normalized matches.
-- Never pass stored completion JSON through to a browser.
WITH checked AS MATERIALIZED (
    SELECT CASE
        WHEN s.consumed_at IS NOT NULL THEN 'consumed'
        WHEN s.expires_at < statement_timestamp() OR s.completion_code_expires_at < statement_timestamp() THEN 'expired'
        WHEN s.browser_session_key <> $3 THEN 'mismatch'
        WHEN s.xmin::text::bigint <> $4 OR s.intent <> 'login'
          OR s.provider_type <> 'linuxdo' OR s.provider_key <> 'linuxdo' THEN 'changed'
        ELSE 'check'
    END AS state, s.provider_subject, s.upstream_identity_claims, s.redirect_to, s.resolved_email
    FROM public.pending_auth_sessions s WHERE s.id=$1 AND s.session_token=$2
), source AS MATERIALIZED (
    SELECT 'check' AS state, $5::text AS subject, $6::text AS compat,
           NULL::text AS redirect, NULL::text AS display_name, NULL::text AS avatar, NULL::text AS submitted
    WHERE $1::bigint IS NULL
    UNION ALL
    SELECT state, provider_subject,
           CASE WHEN state='check' THEN upstream_identity_claims->>'compat_email' END,
           CASE WHEN state='check' THEN redirect_to END,
           CASE WHEN state='check' THEN upstream_identity_claims->>'suggested_display_name' END,
           CASE WHEN state='check' THEN upstream_identity_claims->>'suggested_avatar_url' END,
           CASE WHEN state='check' AND $7::boolean THEN resolved_email END
    FROM checked
)
SELECT CASE
        WHEN src.state <> 'check' THEN src.state
        WHEN EXISTS (SELECT 1 FROM public.auth_identities
                     WHERE provider_type='linuxdo' AND provider_key='linuxdo'
                       AND provider_subject=src.subject) THEN 'changed'
        WHEN octet_length(v.value)>16384 OR octet_length(f.value)>16384 THEN 'unavailable'
        ELSE 'ok'
       END AS state,
       coalesce(v.value='true',false) AS verify_email,
       coalesce(f.value='true',false) AS force_email,
       candidate.id, candidate.version, candidate.email,
       src.subject, src.compat, src.redirect, src.display_name, src.avatar
FROM source src
LEFT JOIN public.settings v ON v.key='email_verify_enabled'
LEFT JOIN public.settings f ON f.key='force_email_on_third_party_signup'
LEFT JOIN LATERAL (
    -- Count ambiguity before applying fixture restrictions. Only synthetic
    -- addresses can be returned, even if another row matched the same key.
    SELECT id, xmin::text::bigint AS version,
           CASE WHEN email ~ '^rust-panel-[0-9]+-[0-9]+-[0-9]+@example[.]invalid$'
                     AND status='active' THEN email END AS email
    FROM public.users WHERE deleted_at IS NULL AND lower(trim(email))=lower(coalesce(src.submitted,src.compat))
    LIMIT 2
) candidate ON true
WHERE current_database()='sub2api_rust_panel_test' AND current_user='postgres'
  AND host(inet_server_addr())='127.0.0.1' AND inet_server_port()=55432
  AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations)=306
