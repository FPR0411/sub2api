-- Validate and project in one read-only statement. The explicit materialization
-- keeps the status checks ahead of the output projection, not a second lookup.
WITH checked AS MATERIALIZED (
    SELECT CASE
        WHEN consumed_at IS NOT NULL THEN 'consumed'
        WHEN expires_at < statement_timestamp()
          OR completion_code_expires_at < statement_timestamp() THEN 'expired'
        WHEN octet_length(browser_session_key) > 4096 THEN 'mismatch'
        WHEN btrim(browser_session_key, $3) NOT IN ('', $2) THEN 'mismatch'
        -- Bind-login stops before inspecting intent, target, or completion JSON.
        WHEN $6::boolean THEN 'browser'
        WHEN $5::boolean AND (btrim(intent,$3)<>'login' OR target_user_id>0) THEN 'invalid_registration'
        WHEN pg_column_size(local_flow_state) > 65536 THEN 'unsupported'
        WHEN $5::boolean AND lower(btrim(local_flow_state#>>'{completion_response,step}',$3))='bind_login_required'
          THEN 'invalid_registration'
        -- A valid registration context alone never authorizes a write.
        WHEN $5::boolean THEN 'registration'
        WHEN jsonb_typeof(local_flow_state->'completion_response') IS DISTINCT FROM 'object'
          THEN 'invalid'
        -- A legacy blank key is not browser proof. An explicit decision would
        -- require a write, and is never processed by this read-only path.
        WHEN NOT $4::boolean OR btrim(browser_session_key, $3) = '' THEN 'unsupported'
        WHEN intent <> 'bind_current_user' OR provider_type <> 'linuxdo' OR provider_key <> 'linuxdo'
          OR target_user_id IS NULL OR target_user_id <= 0 THEN 'unsupported'
        WHEN registration_password_hash <> '' OR completion_code_hash <> ''
          OR completion_code_expires_at IS NOT NULL OR email_verified_at IS NOT NULL
          OR password_verified_at IS NOT NULL OR totp_verified_at IS NOT NULL THEN 'unsupported'
        WHEN octet_length(provider_subject) NOT BETWEEN 1 AND 56
          OR pg_column_size(upstream_identity_claims) > 65536 THEN 'unsupported'
        WHEN octet_length(upstream_identity_claims::text) > 65536
          OR octet_length(local_flow_state::text) > 65536 THEN 'unsupported'
        WHEN provider_subject !~ '^[A-Za-z0-9_-]+$'
          OR resolved_email <> 'linuxdo-' || provider_subject || '@linuxdo-connect.invalid'
          OR upstream_identity_claims->'subject' IS DISTINCT FROM to_jsonb(provider_subject)
          OR upstream_identity_claims->'email' IS DISTINCT FROM to_jsonb(resolved_email)
          THEN 'unsupported'
        WHEN NOT EXISTS (SELECT 1 FROM public.users u WHERE u.id=s.target_user_id
                         AND u.status='active' AND u.deleted_at IS NULL) THEN 'unsupported'
        -- Do not present login, invitation, TOTP or choice states as a bind.
        -- Strip the same four credential keys as Go before checking the shape.
        WHEN (local_flow_state->'completion_response') -
          ARRAY['redirect','access_token','refresh_token','expires_in','token_type']::text[]
          <> '{}'::jsonb THEN 'unsupported'
        WHEN jsonb_typeof(local_flow_state#>'{completion_response,redirect}') <> 'string'
          OR jsonb_typeof(upstream_identity_claims->'suggested_display_name') <> 'string'
          OR jsonb_typeof(upstream_identity_claims->'suggested_avatar_url') <> 'string'
          THEN 'unsupported'
        ELSE 'candidate'
    END AS kind, local_flow_state, redirect_to, upstream_identity_claims
    FROM public.pending_auth_sessions s WHERE session_token=$1
), projected AS MATERIALIZED (
    -- No field extraction for a rejected session, even if the stored claims
    -- are large. Only the three public fields can reach the final byte checks.
    SELECT COALESCE(local_flow_state#>>'{completion_response,redirect}',redirect_to) AS redirect,
           COALESCE(upstream_identity_claims->>'suggested_display_name','') AS display_name,
           COALESCE(upstream_identity_claims->>'suggested_avatar_url','') AS avatar
    FROM checked WHERE kind='candidate'
)
SELECT kind,
    CASE WHEN octet_length(redirect)<=2048 THEN redirect END,
    CASE WHEN octet_length(display_name)<=512 THEN display_name END,
    CASE WHEN octet_length(avatar)<=2048 THEN avatar END
FROM checked LEFT JOIN projected ON true
