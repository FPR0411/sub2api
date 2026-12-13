-- The synthetic user is locked first. Neither the original login row nor its
-- existing identity may be replaced, even by one with the same provider key.
SELECT s.redirect_to, s.upstream_identity_claims->>'suggested_display_name',
       s.upstream_identity_claims->>'suggested_avatar_url'
FROM public.pending_auth_sessions s
JOIN public.auth_identities i ON i.id=$7 AND i.user_id=s.target_user_id
    AND i.provider_subject=s.provider_subject AND i.provider_type=s.provider_type
    AND i.provider_key=s.provider_key AND i.xmin::text::bigint=$8
WHERE s.id=$1 AND s.session_token=$2 AND s.browser_session_key=$3
  AND s.target_user_id=$4 AND s.xmin::text::bigint=$5 AND s.resolved_email=$6
  AND s.intent='login' AND s.provider_type='linuxdo' AND s.provider_key='linuxdo'
  AND s.consumed_at IS NULL AND s.expires_at>=statement_timestamp()
  AND s.registration_password_hash='' AND s.completion_code_hash=''
  AND s.completion_code_expires_at IS NULL AND s.email_verified_at IS NULL
  AND s.password_verified_at IS NULL AND s.totp_verified_at IS NULL
  AND s.local_flow_state->'completion_response'=jsonb_build_object('redirect',s.redirect_to)
  AND octet_length(s.redirect_to)<=2048
  AND octet_length(s.upstream_identity_claims->>'suggested_display_name')<=512
  AND octet_length(s.upstream_identity_claims->>'suggested_avatar_url')<=2048
  AND octet_length(i.metadata::text)<=65536
FOR UPDATE OF s,i
