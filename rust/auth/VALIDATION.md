# Pure auth compatibility primitives — local validation

Scope: JWT/time/token-version/session-fingerprint only. This does **not** implement login HTTP, PostgreSQL user loading, refresh Redis state, captcha, MFA, OAuth, authorization, or successful authentication. `password.rs` is owned by a parallel worker; its evidence is separate. Root owns Cargo manifests and lockfile.

## Source contract

Pinned original: `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, backend/frontend source unchanged according to lead's independent diff verification.

- `backend/internal/service/auth_service.go:53-69,1376-1415,1448-1487`: 8192-byte validator input limit; HS256 emitted, HS256/HS384/HS512 accepted, HMAC raw configured secret; default exp/nbf validation, no required exp, no configured issuer/audience/subject/iat policy. Claims user_id/email/role/token_version, optional sid/bnd, and registered claims. Missing integer/string fields retain Go zero values. Expired errors retain parsed claims but are never a successful validation result.
- `auth_service.go:1959-1970`, `user_service.go:1062-1067`: resolved token version is base XOR (big-endian first64bits SHA256(lower(trim(email))+LF+password_hash) & 0x7fff_ffff_ffff_ffff). No token_version database column. Resolved users must not be fingerprinted twice.
- `backend/internal/service/session_binding.go:22-34`: trim IP/UA, empty+empty gives empty, otherwise first16bytes SHA256(IP+LF+UA) lowercase hex.
- `backend/internal/config/config.go:2455-2459,2929-2936,3058-3081`: default access24hours (minute override0), refresh30days, refresh-window2minutes; configured secret trimmed and >=32 UTF8bytes. This crate's primitive `JwtSecret::new` accepts exact caller bytes; deployment configuration validation remains the caller's obligation. Window setting is not enforced by the original RefreshTokenPair path.

## Public API

- `JwtSecret::new(bytes)`: redacted Debug, no secret accessors, no implicit encoding change.
- `JwtClaims`: typed integer user_id/token_version, String identity/session fields, optional integer second exp/nbf/iat, registered issuer/subject/audience/jti. Custom Deserialize matches null scalar handling, ASCII case-insensitive tagged fields, duplicate last-value semantics and Go numeric dates (numbers or numeric strings, second precision).
- `access_claims(user_id,email,role,version,sid,bnd,now,lifetime_seconds)`: explicit UNIX second clock and caller-generated session ID; checked expiry addition.
- `sign_hs256(&claims,&secret) -> Result<String,JwtError>`: real RustCrypto HMAC, Go JSON HTML/separator escaping, unpadded URL-safe base64.
- `validate_jwt(token,&secret,now) -> Result<JwtClaims,JwtError>`: HMAC crate constant-time verification, exact signature length, rejects any other algorithm; byte cap before decode; temporal failure never returns Ok. Expired has boxed claims for the original expired-token inspection behavior, not authorization.
- `normalize_email`, `derived_token_version`, `session_binding_hash`: pure deterministic functions. Password hash bytes are not normalized.

## Explicit safety boundaries / known differences

- No DB/user active/version/session setting checks are performed by pure JWT validation; a valid signature is **not** authorization. HTTP middleware must reload current user and check status/token_version, backend mode, optional binding, etc.
- Missing exp/nbf is accepted because the pinned parser accepts it; do not invent required registered claims during parity integration without a documented policy change.
- Signed generated tokens over8192bytes are refused too (the original only caps validator input), preventing unusable generated tokens.
- Numeric dates outside finite representable i64 seconds fail closed instead of inheriting Go's implementation-dependent overflow conversion. Invalid UTF8 / malformed Unicode JSON rejected by serde may be stricter than Go's replacement behavior. ASCII case-insensitive claim matching is covered; exotic Unicode simple-fold aliases in JSON key names are not claimed as proven parity. Unicode lowercase uses one-scalar Go-style mapping (not full contextual folding); U+0130 is explicitly mapped to i.
- Secrets are redacted in Debug but not zeroized on drop. Do not print credentials/tokens or use these synthetic fixtures as production secrets.

## Commands / observed results

Each Cargo/format command ran in `rust/` with this process-only prelude:

```powershell
$env:CARGO_HOME='D:\文档\deepseek-harness\default-workspace\.tools\cargo'
$env:RUSTUP_HOME='D:\文档\deepseek-harness\default-workspace\.tools\rustup'
$env:PATH="$env:CARGO_HOME\bin;D:\文档\deepseek-harness\default-workspace\.tools\mingit\cmd;$env:PATH"
```

1. Behavioral RED: `cargo test -p sub2api-auth --offline` — exit1, compile succeeded; 1test failed at `HS256 signing must produce a real signed token, got Err(InvalidToken)`.
2. First GREEN same command — exit0, 1test passed (signed roundtrip and exact expiry boundary).
3. Claims RED same command — exit1, 8/10contract tests passed, 2correct failures for null/numeric-string dates and case-insensitive/duplicate claims.
4. Temporary infrastructure block: same command — exit1, `no matching package named bcrypt found` while lead changed manifest; **not** counted as behavioral RED. Lead fetched and locked dependencies independently.
5. Go oracle (working directory `rust/auth/tests/`): `GOTOOLCHAIN=local GO111MODULE=off GOWORK=off GOPROXY=off` set as PowerShell environment variables, then installed `go.exe run .\golden_generator.go`. Exit0, independent stdlib HMAC SHA256/384/512/JSON/base64/SHA256 goldens generated. No Go third-party modules or networking. Initial PowerShell output fixture had encoding/BOM issue; normalized JSON encoding without changing values.
6. GREEN `cargo test -p sub2api-auth --offline` — exit0; 1unit+1Go golden+10contract tests all passed. Cargo warned unused bcrypt/tokio while parallel password scaffold was empty; dependencies were not removed.
7. `rustfmt --edition 2024 --config skip_children=true .\auth\src\lib.rs .\auth\tests\jwt_contract.rs .\auth\tests\go_goldens.rs` — exit0, only owned files formatted.
8. `cargo clippy -p sub2api-auth --all-targets --offline -- -D warnings` — exit0; no Rust code warnings. Cargo manifest unused-dependency warnings remained for the concurrent password task.

## Synthetic goldens

`tests/golden_generator.go` independently recreates the pinned algorithms with Go standard library. `tests/golden_vectors.json` is checked in, so Rust tests never execute Go or access a network.

- Email U+0085/NBSP + `İΣ@EXAMPLE.TEST` + U+3000 => `iσ@example.test`.
- Password-hash fixture `$2a$10$synthetic`, base7 => version `7082239858639884176`.
- Trimmed `192.0.2.1` + LF + `synthetic UA` => binding `ca33563eea8ae53a64dd1aa170085d8f`.
- The HS256 emitted JWT is byte-for-byte equal to Go, including `<&>` and U+2028 escaping. Go HS384/512 tokens also validate.
- Negative contracts cover wrong keys, mutated signatures, disallowed algorithms, malformed tokens, byte cap, future nbf, exact exp boundary, malformed known claim types, optional claims, future iat without invented validation, duplicate fields, empty-session omission and redacted secret Debug.

Remaining full workspace tests/build/HTTP integration are lead-owned. No full-service parity claim.

## Final hardening/integration — 2026-12-11

After the earlier results above, two actual behavioral RED assertions reproduced
private claims leaking through Debug and an absent cumulative outgoing-claims
budget. JwtClaims now redacts Debug (including inside Expired errors), outgoing
text/audience budgets are preflighted, and JSON serialization has an8192-byte
writer cap before the bounded Go-escaping phase and final token-length check.
Independent final root run:2 auth lib assertions +1 Go golden +12 JWT contracts
+3 password contracts =18 passed. The password contracts contain41 independent
Go x/crypto0.58 vectors, not41 separately registered tests. Workspace Clippy with
-D warnings, format, all tests and release build passed. No HTTP auth endpoint
was wired by this checkpoint; see `RUST_FOUNDATIONS_VALIDATION.md` and
`PASSWORD_VALIDATION.md`.
