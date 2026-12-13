UPDATE public.pending_auth_sessions AS s
SET target_user_id=$2, resolved_email=$3, updated_at=statement_timestamp(),
    local_flow_state=jsonb_set(local_flow_state,'{completion_response}',$4::text::jsonb)
WHERE s.id=$1 AND s.target_user_id IS NULL AND s.consumed_at IS NULL
  AND s.expires_at >= statement_timestamp()
  AND (s.completion_code_expires_at IS NULL OR s.completion_code_expires_at >= statement_timestamp())
  AND NOT EXISTS (SELECT 1 FROM public.auth_identities i
                  WHERE i.provider_type='linuxdo' AND i.provider_key='linuxdo'
                    AND i.provider_subject=s.provider_subject)
  AND NOT EXISTS (SELECT 1 FROM public.users u WHERE u.deleted_at IS NULL
                  AND lower(trim(u.email))=$3 AND u.id<>$2)
  -- Creation offers a choice before checking new-user CAPTCHA. Send-code
  -- additionally verifies the configuration has not changed during lock wait.
  AND (NOT $7::boolean OR NOT EXISTS (SELECT 1 FROM public.settings
                  WHERE key IN ('turnstile_enabled','tencent_captcha_enabled','aliyun_captcha_enabled')
                    AND (value='true' OR octet_length(value)>65536)))
  AND coalesce((SELECT value='true' FROM public.settings WHERE key='email_verify_enabled'),false)=$5
  AND coalesce((SELECT value='true' FROM public.settings WHERE key='force_email_on_third_party_signup'),false)=$6
RETURNING xmin::text::bigint
