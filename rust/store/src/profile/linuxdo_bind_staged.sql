-- Fresh READ COMMITTED snapshot after subscription, avatar and policy waits.
-- Pending and user rows are locked; the identity and decision are our inserts.
SELECT EXISTS (SELECT FROM public.users other WHERE other.deleted_at IS NULL
               AND lower(trim(other.email))=$4 AND other.id<>$3) AS ambiguous
FROM public.pending_auth_sessions s
JOIN public.identity_adoption_decisions d ON d.pending_auth_session_id=s.id
JOIN public.auth_identities i ON i.id=d.identity_id AND i.user_id=$3
    AND i.provider_type=s.provider_type AND i.provider_key=s.provider_key
    AND i.provider_subject=s.provider_subject
JOIN public.users u ON u.id=i.user_id AND u.email=$4 AND u.status='active'
    AND u.deleted_at IS NULL AND NOT u.totp_enabled
WHERE s.id=$1 AND s.xmin::text::bigint=$2 AND s.intent='login'
  AND s.provider_type='linuxdo' AND s.provider_key='linuxdo'
  AND s.target_user_id IS NOT DISTINCT FROM $5::bigint
  AND s.consumed_at IS NULL AND s.expires_at>=statement_timestamp()
  AND s.completion_code_expires_at IS NULL
  AND coalesce((SELECT value='true' FROM public.settings WHERE key='email_verify_enabled'),false)=$6
  AND coalesce((SELECT value='true' FROM public.settings WHERE key='force_email_on_third_party_signup'),false)=$7
