-- Only the issuing mock knows all three original row versions. A changed
-- flow cannot fall through to the binding prompt or be treated as a login.
-- The original, unmodified completion contains only the local redirect.
SELECT CASE
    WHEN s.consumed_at IS NOT NULL THEN 'consumed'
    WHEN s.expires_at < statement_timestamp()
      OR s.completion_code_expires_at < statement_timestamp() THEN 'expired'
    WHEN s.browser_session_key <> $3 THEN 'mismatch'
    WHEN s.xmin::text::bigint <> $4 OR s.target_user_id IS DISTINCT FROM $5
      OR s.intent <> 'login' OR s.provider_type <> 'linuxdo' OR s.provider_key <> 'linuxdo'
      THEN 'changed'
    -- Go checks the current user before backend mode. Unlike the callback,
    -- service.User.IsActive and IsAdmin use exact comparisons here.
    WHEN u.id IS NULL OR u.deleted_at IS NOT NULL THEN 'missing_user'
    WHEN u.status <> 'active' THEN 'inactive'
    WHEN m.key IS NOT NULL AND (m.value IS NULL OR octet_length(m.value) > 16384)
      THEN 'unavailable'
    WHEN m.value = 'true' AND u.role <> 'admin' THEN 'admin_only'
    WHEN u.xmin::text::bigint <> $6 OR u.email <> s.resolved_email
      OR i.id IS NULL OR i.xmin::text::bigint <> $8 OR i.user_id <> u.id
      OR i.provider_type <> s.provider_type OR i.provider_key <> s.provider_key
      OR i.provider_subject <> s.provider_subject THEN 'changed'
    ELSE 'eligible'
END
FROM public.pending_auth_sessions s
LEFT JOIN public.users u ON u.id = $5
LEFT JOIN public.auth_identities i ON i.id = $7
LEFT JOIN public.settings m ON m.key = 'backend_mode_enabled'
WHERE s.id = $1 AND s.session_token = $2
  AND current_database() = 'sub2api_rust_panel_test' AND current_user = 'postgres'
  AND host(inet_server_addr()) = '127.0.0.1' AND inet_server_port() = 55432
  AND NOT pg_is_in_recovery() AND (SELECT count(*) FROM public.schema_migrations) = 306
