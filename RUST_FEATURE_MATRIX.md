# Sub2API Rust feature-parity audit

Root integration update: 2026-12-13. M2 route review: 2026-12-15. The original v0.2.28 endpoint and business inventory remains the target contract. The initial audit's route-status snapshot is superseded by the current integrated delta in section 0.1; detailed endpoint patterns below remain the exhaustive baseline inventory. `RUST_REWRITE.md` is the phase/cursor source of truth. Shortened server/handler/service/repository/setup/pkg/domain/config paths refer to `backend/internal/`; `ent/schema/` refers to `backend/ent/schema/`.

## Scope, evidence and decision

- Compatibility target: **v0.2.28, `aa5d53fe81509314f371d53e3b3aa6495ac88b00`**, as specified by `AGENTS.md:4`. Preserve the Vue application unchanged; replace **all** backend/core business behavior with Rust. An indefinitely retained Go proxy is not completion.
- Audit date: 2026-12-10. This is a **read-only source audit**, not a test run, production certification, benchmark, security certification or deployment. Only this document is owned/changed by this audit. No networking, CLI, migrations or application execution was used.
- The checked-in original Go and Vue sources were independently verified against the pinned baseline during the 2026-12-11 integration update: `git diff --exit-code aa5d53fe81509314f371d53e3b3aa6495ac88b00 -- backend frontend` returned 0 and both source trees have no working-tree changes. Endpoint counts describe the pinned source; current Rust coverage is recorded in section 0.1.
- Router assembly: `backend/internal/server/router.go:116-136`. All ten production registration sources, setup registration and page registration were read. Handler/service wiring: `backend/internal/handler/wire.go:12-235`, `backend/internal/service/wire.go:21-1106`. Endpoint enumeration below is exhaustive for these registration sources; implementation review is grouped, not a claim to have line-reviewed every Go service/test.

### Status meanings

| Status | Meaning |
|---|---|
| **VERIFIED Rust** | Corresponding reachable Rust behavior is directly present in inspected source, with a focused assertion in source. **Source-verified only**; no assertions were executed in this audit. |
| **partial** | Some relevant code exists, but essential behavior, integration, persistence, variants or acceptance evidence is missing. A helper, mock relay, DTO, route returning an error or unexecuted test does not establish production parity. |
| **not implemented** | No corresponding reachable Rust implementation was found in inspected router/modules. Normal framework 404/405 is not feature implementation. |

### Baseline endpoint counts (method + registered path pattern)

The original route ledger contains 743 unique normal/setup endpoint patterns. Current Rust route registration and behavior status are overlaid below; registration is not proof of behavior parity.

| Registration source | Baseline patterns | Rust registered now | Contract verified | Partial | Not registered |
|---|---:|---:|---:|---:|---:|
| `server/routes/common.go` | 3 | 3 | 3 | 0 | 0 |
| `server/routes/auth.go` | 59 | 59 | 0 | 59 | 0 |
| `server/routes/user.go` | 66 | 66 | 0 | 66 | 0 |
| `server/routes/admin.go` | 432 | 1 | 0 | 1 | 431 |
| `server/routes/custom_admin_keys.go` | 6 | 0 | 0 | 0 | 6 |
| `server/routes/mcp.go` | 9 | 0 | 0 | 0 | 9 |
| `server/routes/model_plaza.go` | 1 | 1 | 0 | 1 | 0 |
| `server/routes/gateway.go` | 125 | 1 | 0 | 1 | 124 |
| `server/routes/payment.go` | 36 | 0 | 0 | 0 | 36 |
| `handler/page_handler.go` | 3 | 0 | 0 | 0 | 3 |
| Setup-only additional unique patterns | 3 | 0 | 0 | 0 | 3 |
| **Union across normal/setup modes** | **743** | **131** | **3** | **128** | **612** |


Counting rules: one wildcard registration is one pattern, not every concrete ID/action/subpath. Different verbs and aliases count separately. Gateway has 116 explicit registration statements; the three Seedance statements expand over four prefixes, adding nine patterns: **125**. MCP's one `Handle` statement expands to three methods. User MCP's five conditional routes are included in the available-feature contract. The private MCP dispatch router reuses routes and is **not** double-counted. CORS-generated OPTIONS, static frontend paths and internal provider URLs are not in these counts. `GET /setup/status` exists in both modes and is counted once in the union. Rust-only `GET /readyz` is an extra route and not baseline coverage.

### 0.1 Current integrated delta

The 2026-12-15 M2 review found **125/125** auth and user patterns mounted (59 + 66). All 125 remain **partial**. The counts below measure registration only. They include fixture-only handlers and explicit refusals.

- The first M2 update added 50 patterns to the initial 58, bringing the total to 108. The additions were 18 auth, 31 user and one model plaza pattern.
- The next 23 brought the total to **131/743**. Auth added two passkey login operations, five provider callbacks, six provider registration forms, six WeChat/OIDC/DingTalk bind and create operations, and two WeChat payment OAuth operations (21). User added two passkey registration operations. This leaves **612** unregistered. The three common contracts retain their earlier status and the other **128** are partial.
- `rust/server/src/lib.rs:165-264` composes direct routes and builders. Expand `auth_http/ceremony.rs`, `auth_http/pending_complete.rs`, `panel/self_external.rs` and `panel/self_external/wechat_payment.rs` when reconciling the counts. The WeChat pair belongs to `auth.go`. The five user MCP endpoints belong to `user.go`. Neither contributes to the separate payment or MCP router totals.

| Go source | Mounted patterns | M2 behavior and limits |
|---|---:|---|
| `auth.go` | 59 | Password login, registration, invitation and promo checks, TOTP challenges, refresh, logout and passkey login have selected local database tests. Verification mail uses loopback SMTP. Recovery and pending OAuth mail require pinned test capture and synthetic addresses. See section 1 for CAPTCHA failures and the limits of provider callbacks, registration and WeChat payment continuation. |
| `user.go` | 66 | Profile/password, identity binding/removal, TOTP, keys, usage, affiliate/redeem/subscription, announcement, notification, channel/monitor and passkey routes have varying local behavior coverage. WebAuthn registration/login ceremonies are implemented and have focused synthetic PostgreSQL tests, but require deployment opt-in/configuration; Tencent/Aliyun action CAPTCHA without a local verifier returns 501, while Turnstile alone does not block passkey begin. MCP config/grants/revocation are implemented while GET/POST authorization explicitly returns 501. Real remote email and complete external identity flows remain unsupported. |
| `model_plaza.go` | 1 | Anonymous vs authenticated projection, explicit persisted channel prices, no fabricated reference prices. |

The initial 58 baseline method/path patterns in `rust/server/src/lib.rs` include `GET /health`, `POST /api/event_logging/batch`, `GET /setup/status`, `POST /v1/chat/completions`, `GET /api/v1/auth/me`, `GET /api/v1/user/profile`, `PUT /api/v1/user`, `PUT /api/v1/user/password`, `POST /api/v1/user/auth-identities/bind/start`, `POST /api/v1/user/account-bindings/email/send-code`, `POST /api/v1/user/account-bindings/email`, `DELETE /api/v1/user/account-bindings/{provider}`, `GET /api/v1/user/platform-quotas`, `GET /api/v1/user/totp/{status,verification-method}`, `POST /api/v1/user/totp/{send-code,setup,enable,disable,step-up}`, `DELETE /api/v1/admin/settings/admin-api-key`, nine usage reads (`/api/v1/usage`, `/{id}`, `/stats`, `/dashboard/stats`, `/dashboard/trend`, `/dashboard/models`, `/dashboard/snapshot-v2`, `/errors`, `/errors/{id}`), `POST /api/v1/usage/dashboard/api-keys-usage`, and `GET /api/v1/user/api-keys/{id}/usage/daily`. The router also mounts `GET /api/v1/groups/available`, `GET /api/v1/groups/rates`, `GET` and `POST /api/v1/keys`, `GET`, `PUT` and `DELETE /api/v1/keys/{id}`, `POST /api/v1/auth/{login,login/2fa,refresh,logout,revoke-all-sessions,oauth/bind-token,oauth/pending/exchange,oauth/pending/send-verify-code,oauth/pending/create-account,oauth/pending/bind-login,register,send-verify-code,validate-invitation-code,validate-promo-code}`, `GET /api/v1/auth/oauth/linuxdo/{start,bind/start,callback}`, `POST /api/v1/auth/oauth/linuxdo/start`, and `GET /api/v1/settings/public`. At that initial checkpoint, three common routes had focused contract checks, 55 were partial and 685 remained unregistered. The Rust-only readiness endpoint returns `503 not_ready`.

Configuration inventory: the original Go `Config` has 42 top-level groups/values in `backend/internal/config/config.go:71-115`, covering server/logging/CORS/security, DB/Redis/operations, JWT/TOTP/WebAuthn/OAuth/captcha, pricing/billing/rate limits, gateway/providers, caches/maintenance/concurrency, image storage/plugins and run-mode/timezone. Rust currently accepts only experimental listener/relay/static-key/upstream/resource-limit/panel settings (`rust/server/src/config.rs:6-14,27-38`); it is **not** a compatible replacement config or environment parser. The detailed data/migration scope and known mismatches are recorded in `RUST_DATA_COMPATIBILITY.md`; local execution evidence and the no-rollout limits are in `RUST_DB_VALIDATION.md` and `RUST_FOUNDATIONS_VALIDATION.md`.


**Current route registration** spans 131 of 743 baseline method/path patterns. Three common routes have verified contracts in the summary table; the other 128 registered patterns remain partial. Existing local test logs cover selected PostgreSQL-backed auth/profile, TOTP, usage/dashboard, keys/groups, affiliate/redeem/subscription, announcements, notifications, monitoring, passkey, recovery, OAuth-context and model-plaza behavior. Some tests use synthetic database fixtures, injected provider doubles and pinned loopback mail capture. The provider gateway remains loopback-mock-only. Full Vue workflows, live external OAuth and email, durable usage settlement, production provider relay, and admin/business workflows remain release gates.

## 1. What Rust actually exposes

Evidence: `rust/server/src/lib.rs`, `rust/server/src/panel/self_*.rs`; `rust/server/src/gateway.rs`; `rust/server/src/panel.rs`; `rust/server/src/config.rs`.

| Endpoint | Status | Concrete evidence / limits |
|---|---|---|
| `GET /health` | **VERIFIED Rust** | Returns `200 {"status":"ok"}` matching `common.go:12-14`; assertion `health_and_readiness_keep_their_documented_contracts` in `rust/server/tests/common_routes.rs:45-54`. No DB readiness is implied. |
| `GET /setup/status` | **VERIFIED Rust** | Returns original completed-install envelope; `setup_status_reports_completed_install_like_the_original` in `rust/server/tests/common_routes.rs:27-36`. It is a fixed response, not an installer/readiness check. |
| `POST /api/event_logging/batch` | **VERIFIED Rust** | Returns the original empty `200`; `event_logging_batch_is_acknowledged_with_an_empty_200` in `rust/server/tests/common_routes.rs:38-43`. |
| `POST /v1/chat/completions` | **partial** | Static configured bearer-key hashes, bounded body/admission, JSON-object syntax check, numeric-loopback-only `local_mock` upstream, buffered JSON or raw SSE relay. No database user/key/group/account, scheduler, provider conversion, production settlement, pricing or moderation. With no upstream it returns 503; a configured production relay remains disabled/501. `gateway.rs:188-209`. |
| `GET /api/v1/auth/me`, `GET /api/v1/user/profile` | **partial** | Real JWT verification and PostgreSQL-backed profile projection, with separate HTTP and real-DB assertions. Full Go token/session, profile and optional-field parity is not closed. `rust/server/src/panel.rs`; `rust/server/tests/panel_postgres.rs`. |
| `PUT /api/v1/user` | **partial** | Authenticated username, balance notification and remote/inline avatar editing with readback, legacy email identity backfill and successful audit in one PostgreSQL transaction. HTTP tests cover field preservation, avatar clearing and compression, and rollback on an identity ownership conflict. Rust caps the body at 256 KiB, avatar URL at 32 KiB, and decoded dimensions for compression at 1024 per side. JPEG bytes can differ. General failed-request auditing remains pending. |
| `PUT /api/v1/user/password` | **partial** | Bounded verification and Go bcrypt hashing, a conditional PostgreSQL update, email identity backfill and sanitized success audit. Local HTTP tests verify old password rejection, access and refresh invalidation, and login with the new password. The store test verifies one concurrent writer for the same old hash. General failed-request auditing remains pending. |
| `POST /api/v1/user/auth-identities/bind/start` | **partial** | Authenticated URL preparation for LinuxDo, OIDC, WeChat and DingTalk. Defaults to `/settings/profile`, validates a relative return path and emits a local GET URL. Rust also rejects backslashes and embedded ASCII controls. No cookies, external calls or identity mutations. LinuxDo supports loopback mock exchange. The other binding providers validate callbacks only under a test switch. Browser acceptance remains open. |
| `POST /api/v1/user/account-bindings/email/send-code` | **partial** | Authenticated, strict mailbox policy and ownership checks allow the current inbox's aliases and reject another account's address. Registration and binding share an exact-address code and cooldown. Numeric loopback SMTP only; no distributed codes or localized templates. |
| `POST /api/v1/user/account-bindings/email` | **partial** | One-time mailbox verification, current password on replacement, initial password and optional first-bind defaults for synthetic accounts. Transactional alias and credential checks, identity replacement, additive grants and body-free success audit. Returns an updated profile and clears local refresh sessions. No distributed revocation or browser acceptance. |
| `DELETE /api/v1/user/account-bindings/{provider}` | **partial** | LinuxDo, OIDC, WeChat and DingTalk. Rechecks the last login method under lock, removes owned records and channels, clears adoption references and revokes MCP grants. A real removal clears local refresh sessions, including pending rotations. No credential version change. The static `/email` DELETE rejection is part of this pattern, not another endpoint. |
| `GET /api/v1/user/platform-quotas` | **partial** | Owner-scoped active rows and nullable limits. Read-only projection applies server-local daily and weekly boundaries and a 720-hour monthly window. The fixture verifies expired and absent windows, empty results and unchanged stored usage. The Rust response is capped at 1,000 rows. |
| `GET /api/v1/user/totp/{status,verification-method}` | **partial** | Authenticated reads use the stored enrollment, optional Unix timestamp, global TOTP switch, and email-verification setting. The administrator override always selects password. |
| `POST /api/v1/user/totp/{setup,enable}` | **partial** | Password or a one-time email code starts a bounded five-minute setup. Confirmation persists the Go-compatible ciphertext, enrollment fields and one success audit in a transaction. |
| `POST /api/v1/user/totp/disable` | **partial** | Password or a one-time email code precedes a conditional update that clears the stored enrollment and records one sanitized audit. Real PostgreSQL tests cover concurrent attempts, status and subsequent login. |
| `POST /api/v1/user/totp/send-code` | **partial** | Uses the signed-in user email, a process-local single-use code and bounded SMTP delivery to a numeric loopback address. Shared state, remote SMTP, templates and Go queue semantics remain pending. |
| `POST /api/v1/user/totp/step-up` | **partial** | Verifies the stored TOTP secret, shares the login attempt limit and issues a bounded 15-minute grant for the current session. Legacy tokens use a user-scoped grant. State is process-local. |
| `DELETE /api/v1/admin/settings/admin-api-key` | **partial** | JWT administrator only, with the existing compliance acknowledgement and step-up gate. Revokes the legacy key and commits a sanitized audit. Compliance management and other administrator key operations remain pending. |
| `GET /api/v1/usage` | **partial** | Authenticated, owner-scoped listing with stable pagination, exact count snapshot, user-field allowlist and real-PostgreSQL HTTP tests. Exact model filtering follows Go's requested-model expression (`requested_model`, fallback to `model`). `api_key_id` checks a live key's owner in the same read-only Repeatable Read transaction. Malformed IDs return 400, missing or soft-deleted keys return 404, and foreign keys return 403. `group_id` filters the historical usage log group and combines with the model and key filters under the authenticated user scope. Request type takes precedence over `stream`; compaction and billing filters combine with the other owner-scoped predicates. Historical request types and missing billing modes follow Go's fallback rules. Date bounds use half-open local calendar days and IANA conversion; empty/invalid zones fall back to Go's default `Asia/Shanghai`. `sort_by=created_at|model` is supported, other fields fall back to `id`; invalid order falls back to descending, with stable ID ties. The flattened regular-user DTO now includes Go-compatible request flags, image/cache metadata, nullable/omitempty handling, and user-visible request metadata while excluding upstream/admin pricing fields. The list returns the shallow user, owned API key and subscription, and localized historical group. The final response model appears when enabled by the recorded channel and different from the displayed request model. Unsupported filter keys return 400. `rust/store/src/usage_list.rs`; `rust/server/tests/panel_postgres.rs`. |
| `GET /api/v1/usage/{id}` | **partial** | Local tests cover authenticated detail for the owner, with Go-compatible 400/404/403 responses and channel-gated `response_model`. A read-only snapshot checks ownership before fetching the usage record. |
| `GET /api/v1/usage/stats` | **partial** | Real PostgreSQL coverage for owner-scoped totals, inbound endpoints, requested-model and key filters, date boundaries and empty results. Rust caps the endpoint grouping response at 1000 buckets and 1 MiB. The configurable server timezone applies to date bounds. Authenticated requests use bounded process-local global and heavy limits. Distributed counters remain pending. |
| `GET /api/v1/usage/dashboard/stats` | **partial** | Live key counts, all-time and current-day usage, average duration, five-minute RPM/TPM, and nonzero-cost effective platform totals. Verified on local PostgreSQL with group precedence and composite account fallback. The server uses the default `Asia/Shanghai` day boundary. |
| `GET /api/v1/usage/dashboard/trend` | **partial** | Reuses usage-stat filters and boundaries. Real-PostgreSQL HTTP coverage for hour, ISO-week and default daily buckets, date labels, owner isolation and empty trends. Rust defaults the configurable server timezone to `Asia/Shanghai` and caps results at 1000 buckets and 1 MiB. |
| `GET /api/v1/usage/dashboard/models` | **partial** | Requested-model aggregation with blank-requested fallback, token ordering, user-visible costs, date labels, ownership and model-source validation. Rust caps results at 1000 models and 1 MiB. |
| `GET /api/v1/usage/dashboard/snapshot-v2` | **partial** | One read-only snapshot for the enabled trend, requested-model and historical group sections. Tests cover flag defaults and validation, date labels, soft-deleted group names, ungrouped records, empty arrays and owner scope. Limits are 1000 buckets per section and 1 MiB for the combined data. |
| `POST /api/v1/usage/dashboard/api-keys-usage` | **partial** | Today and 30-day actual costs for up to 100 requested key IDs. Lookup filters out missing, foreign and soft-deleted keys, keeps idle keys, and scopes usage rows to the key owner. The Rust request body is limited to 16 KiB and two seconds. |
| `GET /api/v1/user/api-keys/{id}/usage/daily` | **partial** | Live-key ownership, 1–90 days, requested-timezone calendar window and default server-timezone buckets. PostgreSQL tests cover standard and actual costs, empty responses and malformed/deleted/foreign keys. |
| `GET /api/v1/usage/errors` | **partial** | Authenticated, opt-in user-error list with literal-model, date, category, status and key filters, stable sorting and pagination. The 100-row page and 1 MiB data limits apply to the projected results. The same visibility and field rules as detail apply, with error bodies omitted. |
| `GET /api/v1/usage/errors/{id}` | **partial** | Exact stored visibility flag, owner-scoped error detail, and identical 404 responses for missing and foreign rows. The response includes the stored error body within a 1 MiB data limit. Key metadata requires matching ownership. |
| `GET /api/v1/groups/available`, `GET /api/v1/groups/rates` | **partial** | User ownership/eligibility and selected localized fields have real-PostgreSQL HTTP coverage; no complete cache, policy or frontend workflow parity. `rust/server/tests/panel_postgres.rs`. |
| `/api/v1/keys` and `/api/v1/keys/{id}` | **partial** | Owner-scoped list/create/detail/update/delete, custom-key syntax and non-oracle collision responses, subscription-group entitlement checks, IP/CIDR rules, quota/expiry/rate-window config/reset and audit have focused real-PostgreSQL coverage. Shared Redis cache/invalidation, usage settlement and other Go behavior remain missing. See current README and panel/gateway PostgreSQL tests. |
| `POST /api/v1/auth/{login,refresh,logout}` | **partial** | Password login uses PostgreSQL and process-local refresh state. Completed login updates activity and backfills the canonical email identity. Eligible pre-existing dual-write email identities receive first-bind defaults once after password or TOTP authentication. No grant is made for login backfill. Logout revokes the supplied local refresh, expires 23 scoped cookies and attempts to consume a pending session when both browser credentials are present. Unhandled DingTalk, email OAuth and promo cookies still return 501. Distributed session revocation, captcha and shared refresh rotation remain pending. |
| `POST /api/v1/auth/oauth/bind-token` | **partial** | Current authenticated JWT only. Returns an empty 204 with a host-only, HttpOnly, SameSite=Lax binding cookie for `/api/v1/auth/oauth`, valid for 600 seconds. HTTPS hints can only add Secure. Logout always expires this cookie. The LinuxDo binding GET revalidates the cookie. |
| `GET`, `POST /api/v1/auth/oauth/linuxdo/start` | **partial** | GET redirects, POST returns the authorization URL as JSON. Backend mode precedes the local POST limit (20/minute per peer) and bounded body. Tencent or Aliyun action captcha fails closed; Turnstile alone does not block this entry. Login clears any stale signed target. Explicit binding still requires the handoff. No provider call, local account creation or login token. Shared rate limiting, real captcha and login completion are missing. |
| `GET /api/v1/auth/oauth/linuxdo/bind/start` | **partial** | Forces binding, checks backend mode, provider settings and the current cookie owner, expires the handoff and returns a 302 with fresh state, browser key, signed user context and optional S256 PKCE. No provider request or identity creation. |
| `GET /api/v1/auth/oauth/linuxdo/callback` | **partial** | Validates the state, browser key format, optional PKCE verifier format, intent and, for binding, the signed target. Login rejects a remaining binding target. Sends failures to the fixed Vue callback fragment and clears six scoped cookies after the parameter checks. By default valid bindings stop at 501 before exchange. Local mocks support a bounded token POST and an optional same-origin userinfo GET. The subject determines the synthetic address. Runtime JSON stops at 501 before creating a pending session. An in-process fixture alone exercises transactional issuance for synthetic binding targets and existing login identities on the disposable panel database. Login matches the exact LinuxDo provider triple, locks the user, rechecks ownership and stores the local address separately from upstream claims. One browser cannot obtain a second handoff after ownership changes. Unlinked fixture subjects with a unique synthetic compatibility match or mandatory email policy can receive a nonterminal choice. Multiple normalized matches stop with `USER_EMAIL_CONFLICT`. The callback does not log in or link identities. |
| `POST /api/v1/auth/oauth/pending/exchange` | **partial** | Process-local per-peer limit (20/minute), optional adoption input, two scoped cookies, read-only session and completion-shape checks. Invalid session states clear only the pending pair. An undecided, matching LinuxDo current-user binding can return a bounded adoption prompt and a local redirect without consuming the session. Only the issuing mock on the disposable database can confirm two explicit choices. All four name and avatar combinations are tested with eligible suggestions. The name is capped at 100 Unicode scalars. The avatar is an allowlisted LinuxDo HTTPS reference, never fetched by the backend. Binding, selected profile fields, decision, first-bind defaults and consumption commit together. For existing-owner login receipts the issuing mock checks the session, exact active status, admin-only policy and identity ownership in a single read-only snapshot. Stale login receipts cannot become binding prompts. An unlinked receipt can return only `choose_account_action_required` or `create_account_required`, without storing decisions, linking, issuing tokens or consuming the session. Eligible login stops at 501 unless a second programmatic fixture switch is on. For a non-TOTP owner it rechecks under lock and reserves refresh capacity. A fresh login decision may omit either flag (default false); validated profile edits, decision and consumption commit together without LinuxDo first-bind rewards. Only then can the pair be exposed. Unsafe suggestions, conflicting prior decisions and ordinary runtime completion remain unsupported. |
| `POST /api/v1/auth/oauth/pending/send-verify-code` | **partial** | Per-peer process-local limit (5/minute), bounded JSON, CAPTCHA configuration and cookie-pair checks. Only the issuing LinuxDo fixture can move an untargeted creation step to an existing synthetic account suggestion. Conflicts return 409. A single winner returns the raw pending status, not a send acknowledgement. For an unclaimed synthetic address, a separate in-process capture pin allows a loopback SMTP message after reserved-address, blacklist, suffix and quota checks. Only acceptance returns the countdown. This is not mailbox proof or account creation. Runtime delivery, external CAPTCHA, distributed limits and browser acceptance remain open. |
| `POST /api/v1/auth/oauth/pending/bind-login` | **partial** | Browser and peer gates, password preflight, independent adoption, owner/grant locks, reversible session reservation, committed pending consumption and single publication for the issuing router only. `local_bind_completion_fixture` additionally requires the in-process preview opt-in; no JSON activation. When enrolled, the local challenge pins the owner, credential version, enrollment, decision and receipt, and sets a separate five-minute HttpOnly proof scoped to `/api/v1/auth/login/2fa`. Only its successful consumption can commit this binding. Ordinary requests remain unsupported. |
| `POST /api/v1/auth/oauth/pending/create-account` | **partial** | Independent per-peer local rate (10/minute), bounded fields and browser context. The issuing LinuxDo fixture can suggest a unique active synthetic account before new-user checks. Concurrent send and create cannot select different targets. New addresses check backend mode and CAPTCHA. With local capture pinned, registration availability and reserved-address rules precede exact-mailbox proof. After proof, validate a trimmed invitation if required, then check duplicate inboxes before address policy and quota. A duplicate triggers a fresh exact lookup: alias alone returns 404, a new exact owner can lead to choice. Recheck the pending session and policy after invitation and quota reads. By default even valid proof ends at 501 without spending either code. A separate in-process `local_signup_fixture` requires login, pending and pinned mail capture. Only synthetic panel addresses may complete: atomic signup and adoption, optional post-commit grants and activity, then two cookie deletions and a raw four-field token pair. Not live signup or bind-login. |
| `POST /api/v1/auth/revoke-all-sessions` | **partial** | Self only, no body required. Clears process-local refresh sessions, including pending rotations, then revokes the user's MCP grants in PostgreSQL. Returns 500 if grant revocation fails; retry is safe. Existing access JWTs retain their credential version. No shared session store or browser acceptance. |
| `POST /api/v1/auth/register` | **partial** | Creates one active PostgreSQL account per normalized inbox, sets signup balance, concurrency and RPM, and issues a token pair. Checks backend mode, admission, CAPTCHA and registration settings, reserved addresses, blacklist and suffix allowlist. Required invitations are checked before email verification and claimed in the creation transaction. A fresh settings check after the claim rolls back both rows if signup policy changed during a lock wait. Registrations subject to a domain quota acquire a Go-compatible lock on the registrable domain and recheck live users. Signup applies the global or email subscription list, then snapshots platform quotas with per-field email overrides. A promo credit updates the balance, cumulative positive recharge, usage and counter atomically after signup. A profile is created independently of the referral switch. Enabled referrals bind only an unbound account and increment the inviter count atomically. |
| `POST /api/v1/auth/validate-promo-code` | **partial** | Read-only, case-insensitive lookup with status precedence, optional bonus and a process-local 10/minute peer limit. Preview reserves no uses. A database error returns a service error. |
| `POST /api/v1/auth/validate-invitation-code` | **partial** | Read-only preflight returns `valid` and optional `error_code` for the Vue form. Like Go it checks type and stored status, not the expiry timestamp. Registration enforces expiry. The 10/minute peer limit is process-local. Database failures return a service error. |
| `POST /api/v1/auth/send-verify-code` | **partial** | Backend-mode, peer rate, CAPTCHA configuration, duplicate inbox and address policy checks precede loopback SMTP delivery. The response includes the Go 60-second countdown. Distributed state, remote SMTP, templates and the Go mail queue remain pending. |
| `POST /api/v1/auth/login/2fa` | **partial** | Password login issues a five-minute challenge for enrolled users. Rust reads Go AES-256-GCM ciphertext and consumes each challenge once after valid TOTP. Per-user attempts and challenges are bounded and process-local. Only the LinuxDo test fixture can complete a pending OAuth binding through this challenge. |
| `GET /api/v1/settings/public` | **partial** | Selected public settings/defaults have real-PostgreSQL HTTP tests; this is not full settings/admin/cache parity. `rust/server/tests/public_settings_postgres.rs`. |
| `GET /readyz` (Rust addition) | **VERIFIED Rust**, intentionally unready | Always 503 `not_ready`, including when mock transport exists; assertion in `rust/server/tests/common_routes.rs:45-54`. Not a claim of readiness and not part of baseline endpoint counts. |

### M2 behavior and explicit limits

The following rows cover the 73 patterns added after the initial 58. Paths start at `/api/v1`. All remain **partial**. Source paths below are relative to `rust/server/src/`.

| Pattern group | Count | Local evidence and limits |
|---|---:|---|
| `POST /auth/{forgot-password,reset-password}` | 2 | `panel/self_recovery.rs` supports a one-time reset and revocation for eligible synthetic users with pinned mail capture. Password recovery proofs live in memory. |
| `GET /settings/email-unsubscribe` | 1 | `panel/self_notice.rs` verifies signed claims and persists preferences for supported events. Public settings, unsubscribe and model plaza share a local public-IP limit when peer information is available. |
| `GET,POST /auth/oauth/{github,google,wechat,oidc,dingtalk}/start`, `GET` on each `/callback`, `GET /auth/oauth/{wechat,oidc,dingtalk}/bind/start` | 18 | `panel/self_external.rs` returns 501 `OAUTH_CALLBACK_UNSUPPORTED` without the in-process fixture. It validates context with the fixture, then stops at 501 `OAUTH_EXCHANGE_UNSUPPORTED`. Automatic OIDC discovery can return 501 `OIDC_DISCOVERY_UNSUPPORTED`. |
| `POST /auth/oauth/{github,google,linuxdo,wechat,oidc,dingtalk}/complete-registration` | 6 | `auth_http/pending_complete.rs` checks provider-specific forms, inspects a browser-bound session and can advance or return a choice. Ordinary account completion remains unavailable (501 `PENDING_AUTH_COMPLETION_UNSUPPORTED`). |
| `POST /auth/oauth/{linuxdo,wechat,oidc,dingtalk}/{bind-login,create-account}` | 8 | `auth_http/pending_bind_login.rs` and `auth_http/pending_verify.rs` check the provider selected by the route. Only LinuxDo can use the synthetic completion fixtures. The other three providers cannot commit a binding or signup through these routes. |
| `GET /auth/oauth/wechat/payment/{start,callback}` | 2 | `panel/self_external/wechat_payment.rs` returns 501 without an injected test provider. The test path preserves the purchase context and signs resume claims. No order, charge or fulfillment occurs. |
| `POST /auth/passkey/login/{begin,finish}`, `POST /user/passkeys/register/{begin,finish}` | 4 | `auth_http/ceremony.rs` uses configured RP and origins, local challenge state, WebAuthn verification and persistent credentials. Synthetic tests exercise discoverable login, legacy handles and authenticator extensions. Browser and device acceptance remains open. |
| `GET /user/passkeys`, `PATCH,DELETE /user/passkeys/{id}` | 3 | `panel/self_passkeys.rs` scopes summaries and mutations to the owner. Removal requires the current password. |
| `GET /user/mcp/{config,grants}`, `DELETE /user/mcp/grants/{id}`, `GET,POST /user/mcp/authorize` | 5 | `panel/self_mcp.rs` projects the configured resource and lists or revokes owned grants. Authorization has only authentication and configuration checks. It returns 503 for an unavailable resource or 501 after those checks. Preview, approval, denial and code issuance remain unavailable. |
| `POST /user/notify-email/{send-code,verify}`, `PUT /user/notify-email/toggle`, `DELETE /user/notify-email` | 4 | `panel/self_notice.rs` stores preferences and checks owner-bound codes. Sending requires a pinned loopback capture and `@example.invalid` recipients. |
| `GET /user/aff`, `POST /user/aff/transfer`, `GET /redeem/history`, `POST /redeem` | 4 | `panel/self_affiliate.rs` and `panel/self_redeem.rs` cover profile, transfer, history and selected redemption transactions. Unsupported types return 400 `REDEEM_CODE_UNSUPPORTED_TYPE`. |
| `GET /subscriptions` and its `/active`, `/progress`, `/summary` views, `GET /announcements`, `POST /announcements/{id}/read` | 6 | `panel/self_subscriptions.rs` projects owned subscriptions. `panel/self_announcements.rs` filters visibility and preserves the first read time. Admin lifecycle and purchase flows remain open. |
| `GET /channels/available`, `GET /model-plaza` | 2 | `panel/self_channels.rs` applies visibility and projects persisted prices. Full reference pricing and provider model discovery remain open. |
| `GET /channel-monitors`, `GET /channel-monitors/{id}/status`, six `GET /channel-monitor-v2/` views in section 2C | 8 | `panel/self_monitors.rs` serves existing status data and gated passive rollups. Active probes, scheduling and admin operations remain open. |

**Other explicit failures.** Password login and passkey login initiation return 501 `CAPTCHA_UNSUPPORTED` when Tencent or Aliyun action CAPTCHA is enabled; Turnstile alone does not block the action. Recovery and OAuth starts also reject unsupported CAPTCHA actions. Registration without a configured panel returns 501 `REGISTRATION_UNSUPPORTED`. Its CAPTCHA configuration failures return 503. LinuxDo can stop at 501 during login, exchange, userinfo or pending issuance. Unsupported OAuth logout state can return 501 even after local cleanup. Unknown group types still return 501; custom keys and active subscription-group bindings are implemented locally, while distributed key cache and full usage settlement remain open. See `auth_http.rs`, `panel/linuxdo_callback.rs`, `panel/self_recovery.rs` and `panel.rs`.

**Local evidence.** Focused examples in `rust/server/tests/panel_postgres/` include `self_ceremony::platform_passkey_registers_and_authenticates_only_its_owner`, `self_external::external_callbacks_check_browser_context_without_exchanging_codes`, `self_external::payment_oauth_preserves_the_purchase_and_uses_distinct_signed_resume_claims`, `self_legacy::complete_registration_matches_provider_specific_forms_and_browser_status` and `self_mcp::disabled_mcp_still_lists_and_revokes_only_owned_grants`. Existing local results cover these specific assertions on synthetic fixtures. This documentation update ran no tests.

Reusable code is not routed business parity:

- `rust/resource/src/lib.rs:40-140`: atomic shared byte budget + non-cloneable RAII reservation. A protected-capacity accounting primitive, **not measured RSS**, distributed concurrency or total allocator control.
- `rust/protocol/src/lib.rs:51-168,170-223`: bounded incremental LF/CRLF SSE decoder and narrow chat/Responses usage extraction; `[DONE]`, null/absent usage and malformed counters distinguished. **Not called by the inspected HTTP relay**, not a full protocol bridge, tokenizer or billing extractor for all providers/media.
- `rust/billing/src/lib.rs:4-146,180-249`: command validation, Go-compatible fingerprint and eight-decimal quantization helpers. `rust/store/` runs a locally tested transactional settlement boundary, but there is no HTTP/provider usage-to-settlement integration, durable usage-log write/recovery loop or full pricing engine. See `RUST_DB_VALIDATION.md`.
- `rust/store/`: tested local-only PostgreSQL billing boundary: bounded pool/admission, hot/archive dedup, balance/subscription/key/account effects and transactional scheduler outbox. Still no HTTP settlement or usage-row/recovery integration. See `RUST_DB_VALIDATION.md`.
- `rust/migrations/` and `rust/auth/`: tested local-only original SQL runner and JWT/bounded-bcrypt primitives. Store identity/settings repositories and selected database-backed login/profile/panel routes now exist; these are narrow slices, not complete auth/session or route parity. See `RUST_FOUNDATIONS_VALIDATION.md` and the current route delta above.
- `rust/server/src/cli.rs:11-34`, `config.rs:75-185`: strict JSON config/CLI parsing with redacted errors and mock safety gates; **not** original config/setup/settings compatibility.

## 2. Exhaustive grouped endpoint ledger

Sections 2A-2J enumerate the fixed Go baseline, not current Rust completion. Their old status annotations are superseded by section 0.1 and the current behavior notes in section 1. Every baseline pattern not explicitly registered in section 0.1 remains unimplemented in Rust. Each heading below gives source lines that establish verbs, paths and final handler binding; Go tests and source are the behavior oracle, not evidence that Rust matches them.

Notation: paths in a block are suffixes appended to that block's stated prefix; `""` means exactly the prefix, without adding a trailing slash. `GET,POST /x` means two endpoints. Braces enumerate **all** alternatives and expand one-for-one; they are not literal URL syntax. No unspecified `etc.` routes are implied.

### 2A. Common, setup and pages

Source: `server/routes/common.go:9-31`; `setup/handler.go:22-63`; `handler/page_handler.go:260-283`.

```text
GET  /health                         VERIFIED Rust (section 1)
POST /api/event_logging/batch         Claude telemetry sink, empty 200
GET  /setup/status                    normal: code=0, needs_setup=false, step=completed;
                                     setup: dynamic needs_setup, step=welcome
POST /setup/test-db                   setup-only, guarded after installation
POST /setup/test-redis                setup-only, guarded after installation
POST /setup/install                   setup-only, serialized install/config/admin initialization
GET  /api/v1/pages                    admin + compliance, list markdown slugs
GET  /api/v1/pages/:slug              JWT + menu visibility, raw markdown
GET  /api/v1/pages/:slug/images/*filename  public image visibility, traversal/symlink protection
```

Frontend delivery/injected settings/CSP are separate non-counted features: `server/router.go:40-90`; page content/1 MiB limit/visibility/symlink checks `page_handler.go:18-258`.

### 2B. Auth and public configuration — 59

Source: `server/routes/auth.go:29-260`. Prefix `/api/v1/auth` except settings paths explicitly shown. Backend-mode auth guard and audit wrap auth; high-risk entrypoints fail closed on Redis rate-limit failure. Authenticated final three routes require JWT/user-mode guard/global panel limit.

```text
POST /{register,login,login/2fa,passkey/login/begin,passkey/login/finish,
       send-verify-code,refresh,logout,validate-promo-code,validate-invitation-code,
       forgot-password,reset-password}
GET,POST /oauth/linuxdo/start
GET /oauth/linuxdo/{bind/start,callback}
POST /oauth/linuxdo/{complete-registration,bind-login,create-account}
GET,POST /oauth/github/start
GET /oauth/github/callback
POST /oauth/github/complete-registration
GET,POST /oauth/google/start
GET /oauth/google/callback
POST /oauth/google/complete-registration
GET,POST /oauth/wechat/start
GET /oauth/wechat/{bind/start,callback,payment/start,payment/callback}
POST /oauth/wechat/{complete-registration,bind-login,create-account}
GET,POST /oauth/oidc/start
GET /oauth/oidc/{bind/start,callback}
POST /oauth/oidc/{complete-registration,bind-login,create-account}
GET,POST /oauth/dingtalk/start
GET /oauth/dingtalk/{bind/start,callback}
POST /oauth/dingtalk/{complete-registration,bind-login,create-account}
POST /oauth/pending/{exchange,send-verify-code,create-account,bind-login}
GET /me
POST /{revoke-all-sessions,oauth/bind-token}
```

Additionally, prefix `/api/v1/settings` (`auth.go:243-248`):

```text
GET /{public,email-unsubscribe}
```

Implementation references: `handler/auth_handler.go`; `handler/auth_{linuxdo,wechat,oidc,dingtalk}_oauth.go`, `auth_email_oauth.go`, `auth_oauth_pending_flow.go`; `service/auth_service.go:26-113,167-1983` (bcrypt, access/refresh token families, revocation/binding, registration grants, captcha, invitation/promo/default quota/subscription); `handler/passkey_handler.go`; `service/passkey_service.go`. Must preserve all OAuth providers and bind/registration states, not only login passwords.

### 2C. JWT user APIs — 66

Source: `server/routes/user.go:20-163`. All use JWT + backend-mode user guard + global panel rate limit + mutation/security audit. Heavy usage and V2 monitor reads have additional limits/gates. Five `/user/mcp/*` routes are registered when `h.MCPOAuth != nil`.

Prefix `/api/v1/user`:

```text
GET /{profile,aff,platform-quotas,api-keys/:id/usage/daily}
PUT ""
PUT /password
POST /aff/transfer
POST /account-bindings/email/{send-code,}  (send-code and exact /account-bindings/email)
DELETE /account-bindings/:provider
POST /auth-identities/bind/start
POST /notify-email/{send-code,verify}
PUT /notify-email/toggle
DELETE /notify-email
GET /totp/{status,verification-method}
POST /totp/{send-code,setup,enable,disable,step-up}
GET /passkeys
POST /passkeys/register/{begin,finish}
PATCH,DELETE /passkeys/:id
GET /mcp/{config,grants,authorize}
DELETE /mcp/grants/:id
POST /mcp/authorize
```

Prefix `/api/v1`:

```text
GET,POST /keys
GET,PUT,DELETE /keys/:id
GET /groups/{available,rates}
GET /channels/available
GET /usage
GET /usage/{errors,errors/:id,:id,stats,dashboard/stats,dashboard/trend,
            dashboard/models,dashboard/snapshot-v2}
POST /usage/dashboard/api-keys-usage
GET /announcements
POST /announcements/:id/read
POST /redeem
GET /redeem/history
GET /subscriptions
GET /subscriptions/{active,progress,summary}
GET /channel-monitors
GET /channel-monitors/:id/status
GET /channel-monitor-v2/{dimensions,snapshot,models,matrix,errors,users}
```

Implementation references: `handler/user_handler.go`, `api_key_handler.go`, `usage_handler.go`, `totp_handler.go`, `passkey_handler.go`, `redeem_handler.go`, `subscription_handler.go`, `channel_monitor_v2_handler.go`. Key behavior/partial field updates/ownership/quota windows/cache invalidation: `service/api_key_service.go:29-202`; account-security/token lifecycle: `service/auth_service.go`; API-key syntax and validity are **not** equivalent to Rust's static 24-byte minimum config keys.

### 2D. Admin APIs — 432 + scoped keys 6

Common prefix **`/api/v1/admin`**. Source `server/routes/admin.go:26-135`: admin auth (session or constrained admin-key capabilities), global panel limit, audit, deployment compliance, scoped-account interception; additional handler ownership/scope checks remain mandatory. Every entry below is **not implemented** in Rust.

#### Deployment compliance, audit and risk/prompt controls

Sources: `admin.go:138-192`.

```text
GET /compliance
POST /compliance/accept
GET /audit-logs
GET /audit-logs/:id
POST /audit-logs/clear                 inline fresh TOTP; not merely a step-up window
GET,PUT /risk-control/config
GET /risk-control/{accounts/search,status,logs}
POST /risk-control/api-keys/test
POST /risk-control/users/:user_id/unban
DELETE /risk-control/{hashes,hashes/all}
GET,PUT /prompt-audit/config
POST /prompt-audit/endpoints/probe
GET /prompt-audit/{runtime,events,events/:id}
DELETE /prompt-audit/events/:id
POST /prompt-audit/events/{batch-delete,delete-preview,delete-by-filter}
PUT /api-keys/:id
```

Handlers/services: `handler/admin/content_moderation_handler.go`, `audit_log_handler.go`, `compliance_handler.go`; `backend/internal/securityaudit/`; `service/content_moderation_service.go`, `audit_log_service.go`, `admin_compliance.go`. Risk controls and independent prompt audit are distinct features; neither can be replaced by request logging.

#### Ops and dashboards

Sources: `admin.go:194-301`. Prefix `/api/v1/admin/ops`:

```text
GET /{concurrency,user-concurrency,account-availability,realtime-traffic}
GET,POST /alert-rules
PUT,DELETE /alert-rules/:id
GET /alert-events
GET /alert-events/:id
PUT /alert-events/:id/status
POST /alert-silences
GET,PUT /email-notification/config
GET,PUT /runtime/alert
GET,PUT /runtime/logging
POST /runtime/logging/reset
GET,PUT /advanced-settings
GET,PUT /settings/metric-thresholds
GET /ws/qps                          WebSocket, not a plain JSON endpoint
GET /errors
GET /errors/:id
PUT /errors/:id/resolve
GET /request-errors
GET /request-errors/:id
GET /request-errors/:id/upstream-errors
PUT /request-errors/:id/resolve
GET /{ingress-rejections,ingress-rejections/health,auth-cache-invalidation/health}
GET /upstream-errors
GET /upstream-errors/:id
PUT /upstream-errors/:id/resolve
GET /requests
GET /system-logs
POST /system-logs/cleanup
GET /system-logs/health
GET /dashboard/{snapshot-v2,overview,throughput-trend,latency-histogram,error-trend,
                error-distribution,openai-token-stats}
```

Prefix `/api/v1/admin/dashboard`:

```text
GET /{snapshot-v2,stats,realtime,trend,models,groups,api-keys-trend,users-trend,
      users-ranking,user-breakdown}
POST /{users-usage,api-keys-usage,aggregation/backfill}
```

Implementation: `handler/admin/ops_handler.go`, `dashboard_handler.go`; `service/wire.go:393-407,534-604,680-691,748-801` (aggregation, metrics, alerts, cleanup, system-log sink, scheduled reports, ingress rejection aggregation). Persisted history, resolution state and data scope are required, not empty arrays/zero dashboards.

#### Users and groups

Sources: `admin.go:303-361`. Prefix `/api/v1/admin/users`:

```text
GET,POST ""
GET,PUT,DELETE /:id
POST /:id/auth-identities
POST /:id/balance
GET /:id/{api-keys,usage,balance-history,rpm-status,platform-quotas,attributes}
POST /:id/replace-group
POST /{batch-concurrency,batch-limits,batch-disable,blacklist-matches}
PUT /:id/{platform-quotas,attributes}
POST /:id/platform-quotas/reset
```

Prefix `/api/v1/admin/groups`:

```text
GET,POST ""
GET /{all,usage-summary,capacity-summary,live-capability}
PUT /sort-order
GET /:id/model-allowlist-candidates
GET,POST /:id/composite-routes
POST /:id/composite-routes/preview
PUT,DELETE /:id/composite-routes/:route_id
GET,PUT,DELETE /:id
POST /:id/duplicate
GET /:id/{stats,rate-multipliers,api-keys}
PUT,DELETE /:id/rate-multipliers
PUT,DELETE /:id/rpm-overrides
```

Implementation: `handler/admin/user_handler.go`, `group_handler.go`; `service/admin_service.go`, `admin_group.go`, `admin_group_duplicate.go`, `group_capacity_service.go`, `composite_route_resolver.go`; schema `ent/schema/{user,group,composite_model_route,user_platform_quota}.go`. Model allowlists, fallback/composite scheduling, per-user group pricing/RPM, group visibility, user quotas and atomic balance history are separate business obligations.

#### Upstream accounts, operational state and Claude OAuth

Source `admin.go:363-445`. Prefix `/api/v1/admin/accounts`:

```text
GET,POST ""
GET /upstream-billing-rates
GET,PUT /upstream-billing-probe/settings
POST /upstream-billing-probe/{batch,group-preview}
GET,PUT /ollama-cloud-usage/settings
GET,PUT /opencode-go-usage/settings
GET,PUT,DELETE /:id
GET /:id/claude/reset-credits
POST /:id/claude/reset-credits/redeem
POST /:id/duplicate
POST /{check-mixed-channel,import/codex-session,sync/crs,sync/crs/preview}
GET,PUT /:id/grok-media-eligibility
PUT,POST /:id/upstream-billing-probe
GET /:id/ollama-cloud-usage
PUT,DELETE /:id/ollama-cloud-usage/session
PUT /:id/ollama-cloud-usage/auto-refresh
POST /:id/ollama-cloud-usage/refresh
GET /:id/opencode-go-usage
PUT /:id/opencode-go-usage/auto-refresh
POST /:id/opencode-go-usage/refresh
POST /:id/{test,recover-state,refresh,apply-oauth-credentials,set-privacy,refresh-tier,
           clear-error,revert-proxy-fallback,clear-rate-limit,reset-quota,schedulable}
GET /:id/{stats,usage,today-stats,temp-unschedulable,models}
DELETE /:id/temp-unschedulable
POST /{usage/batch,today-stats/batch,models/sync-upstream-preview}
POST /:id/models/sync-upstream
POST /batch
GET,POST /data                       GET requires step-up (raw upstream credentials)
POST /{batch-update-credentials,batch-refresh-tier,bulk-update,batch-delete,
       batch-clear-error,batch-refresh}
GET /antigravity/default-model-mapping
POST /:id/shadow
POST /{generate-auth-url,generate-setup-token-url,exchange-code,
       exchange-setup-token-code,cookie-auth,setup-token-cookie-auth}
```

Implementation: `handler/admin/account_handler.go` plus account data/quota/provider extension files; `service/account_service.go`, `account_usage_service.go`, `account_test_service.go`, `oauth_service.go`, `upstream_billing_probe.go`, `wire.go:125-343`. Must retain account types (`oauth`, `setup-token`, `apikey`, `upstream`, `bedrock`, `service_account`), encryption/redaction, import/export formats, session import/CRS sync, shadow accounts, tier/privacy refresh, recoverability, quota/rate-limit windows and all model-mapping semantics. `managementmcp/catalog.go:123-127` explicitly enumerates account auth types.

#### Provider OAuth/quota/referral operations

Sources: `admin.go:460-523`. Prefix `/api/v1/admin`:

```text
POST /openai/{generate-auth-url,exchange-code,refresh-token,create-from-oauth,
              create-from-codex-pat}
POST /openai/accounts/:id/refresh
GET /openai/accounts/:id/quota
POST /openai/accounts/:id/{quota/refresh,reset-quota,referrals/refresh,referrals/invite}
POST /gemini/oauth/{auth-url,exchange-code}
GET /gemini/oauth/capabilities
POST /antigravity/oauth/{auth-url,exchange-code,refresh-token}
GET /grok/oauth/capabilities
POST /grok/oauth/{auth-url,exchange-code,refresh-token,sso-token,password,
                  create-from-oauth,reconcile}
POST /grok/sso-to-oauth
POST /grok/accounts/:id/{refresh,reset-quota}
GET /grok/accounts/:id/quota
GET /grok/runtime-sanity
GET /cn-providers/accounts/:id/{quota,balance}
```

Provider parity includes supported auth flows, capability gates and quota variants, not one generic API-key relay. Service/provider wiring `service/wire.go:21-27,99-225,293-389`.

#### Proxies, redemption, promotions and announcements

Sources: `admin.go:448-458,525-572`. Prefix `/api/v1/admin`:

```text
GET,POST /proxies
GET /proxies/all
GET,POST /proxies/data               GET requires step-up (proxy passwords)
GET,PUT,DELETE /proxies/:id
POST /proxies/:id/{test,quality-check}
GET /proxies/:id/{stats,accounts}
POST /proxies/{batch-delete,batch}
GET /redeem-codes
GET /redeem-codes/{stats,export,:id}
POST /redeem-codes/{create-and-redeem,generate,batch-delete,batch-update}
DELETE /redeem-codes/:id
POST /redeem-codes/:id/expire
GET,POST /promo-codes
GET,PUT,DELETE /promo-codes/:id
GET /promo-codes/:id/usages
GET,POST /announcements
GET,PUT,DELETE /announcements/:id
GET /announcements/:id/read-status
```

Implementation: `handler/admin/{proxy,redeem,promo,announcement}_handler.go`; `service/admin_proxy.go`, `redeem_service.go`, `promo_service.go`, `announcement_service.go`. Redemption must retain one-use/concurrent safety and entitlement variants, not just add balance.

#### Settings and privileged admin-key lifecycle

Sources `admin.go:574-620`, `custom_admin_keys.go:9-17`. Prefix `/api/v1/admin/settings`:

```text
GET,PUT ""
POST /{test-smtp,send-test-email,email-template-preview}
GET /email-templates
GET,PUT /email-templates/:event/:locale
POST /email-templates/:event/:locale/restore-official
GET /admin-api-key
POST /admin-api-key/regenerate        step-up
DELETE /admin-api-key                 step-up
GET,PUT /{overload-cooldown,rate-limit-429-cooldown,
          openai-images-oauth-unavailable-cooldown,registration-email-blacklist,
          panel-rate-limit,stream-timeout,rectifier,beta-policy,web-search-emulation}
POST /web-search-emulation/{test,reset-usage}
GET,POST /admin-api-keys              POST step-up
PUT /admin-api-keys/:id               step-up
POST /admin-api-keys/:id/rotate       step-up
DELETE /admin-api-keys/:id            step-up
DELETE /admin-api-keys/:id/record     step-up
```

Implementation: `handler/admin/setting_handler.go`, scoped-key handler files; `service/setting_service.go`, `custom_admin_key*` service files; middleware `admin_auth.go`, `admin_only.go`, `step_up.go`. Main settings payload includes many fields not represented by distinct routes: registration/captcha/email/OAuth, branding/menu/pages/frame CSP, modes, provider/client identity, scheduling, pricing, subscription/affiliate, feature visibility, logging/audit, quota and transport policy. Preserve the **entire DTO**, defaults, nullable/secret-mask/update semantics and effects, not merely the GET/PUT URL.

#### Data management, database backup and image object storage

Sources `admin.go:623-677`. Prefix `/api/v1/admin`:

```text
GET /data-management/{agent/health,config}
PUT /data-management/config
GET,POST /data-management/sources/:source_type/profiles
PUT,DELETE /data-management/sources/:source_type/profiles/:profile_id
POST /data-management/sources/:source_type/profiles/:profile_id/activate
POST /data-management/s3/test
GET,POST /data-management/s3/profiles
PUT,DELETE /data-management/s3/profiles/:profile_id
POST /data-management/s3/profiles/:profile_id/activate
GET,POST /data-management/backups
GET /data-management/backups/:job_id
GET,PUT /backups/s3-config
POST /backups/s3-config/test
GET,PUT /backups/image-storage
POST /backups/image-storage/test
GET,PUT /backups/schedule
GET,POST /backups
GET,DELETE /backups/:id
GET /backups/:id/download-url
POST /backups/:id/restore
```

Step-up applies to data-management S3 create/update/activate and backup creation; backup S3/image-storage PUT, create, download URL and restore. Source exact gates at `admin.go:636-675`. Implementation: `handler/admin/{data_management,backup}_handler.go`; `service/data_management_service.go`, `backup_service.go`, `image_storage_settings.go`; `service/wire.go:703-746`. Restore/agent/source-profile jobs and generated-image storage are not interchangeable.

#### System, subscription, usage cleanup, attributes, scheduling and extension rules

Sources `admin.go:679-788`. Prefix `/api/v1/admin`:

```text
GET /system/{version,check-updates,rollback-versions}
POST /system/{update,rollback,restart}
GET /subscriptions
GET /subscriptions/:id
GET /subscriptions/:id/progress
POST /subscriptions/{assign,bulk-assign,bulk-action}
POST /subscriptions/:id/{extend,reset-quota,revoke,restore}
DELETE /subscriptions/:id             alias of revoke, not a new delete behavior
GET /groups/:id/subscriptions
GET /users/:id/subscriptions
GET /usage
GET /usage/{stats,search-users,search-api-keys,cleanup-tasks}
POST /usage/cleanup-tasks
POST /usage/cleanup-tasks/:id/cancel
GET,POST /user-attributes
POST /user-attributes/batch
PUT /user-attributes/reorder
PUT,DELETE /user-attributes/:id
POST /scheduled-test-plans
PUT,DELETE /scheduled-test-plans/:id
GET /scheduled-test-plans/:id/results
GET /accounts/:id/scheduled-test-plans
GET,POST /error-passthrough-rules
GET,PUT,DELETE /error-passthrough-rules/:id
GET,POST /tls-fingerprint-profiles
GET,PUT,DELETE /tls-fingerprint-profiles/:id
GET /plugins
GET /plugins/:id
POST /plugins/upload                 step-up
POST /plugins/:id/{enable,disable}    step-up
DELETE /plugins/:id                  step-up
GET,PUT /plugins/:id/config           PUT step-up
GET /plugins/:id/status
POST /plugins/:id/test                step-up
POST /plugins/:id/ui-session
```

One route is **outside admin prefix** but counted in `admin.go:24`:

```text
GET /api/v1/plugin-ui/:token/*path    short-lived capability, validated installed UI assets
```

Implementation: `handler/admin/{system,subscription,usage,user_attribute,scheduled_test,error_passthrough,tls_fingerprint_profile,plugin}_handler.go`; `service/wire.go:46-49,182-187,393-415,635-678,948-998`. Plugin upload/process lifecycle/config/secret handling/IPC/tool effects/UI capabilities require Rust implementation or explicit approved external-plugin compatibility; keeping a Go manager permanently is not parity.

#### Channels, active/passive monitor versions and affiliates

Sources `admin.go:790-877`. Prefix `/api/v1/admin`:

```text
GET,POST /channels
GET /channels/{model-pricing,pricing/sync-models}
GET,PUT,DELETE /channels/:id
GET,POST /channel-monitors
GET,PUT,DELETE /channel-monitors/:id
POST /channel-monitors/:id/{duplicate,run}
GET /channel-monitors/:id/history
GET,POST /channel-monitor-templates
GET,PUT,DELETE /channel-monitor-templates/:id
GET /channel-monitor-templates/:id/monitors
POST /channel-monitor-templates/:id/apply
GET,PUT /channel-monitor-v2/config
GET /channel-monitor-v2/{dimensions,snapshot,models,matrix,errors,users}
GET /affiliates/{invites,rebates,transfers}
GET /affiliates/users
GET /affiliates/users/lookup
POST /affiliates/users/batch-rate
GET /affiliates/users/:user_id/overview
POST /affiliates/users/:user_id/withdraw
PUT,DELETE /affiliates/users/:user_id
```

V1/template administration requires monitor feature enabled; V2 config requires enabled; V2 reads additionally require mode `v2` (`admin.go:879-911`). Retain quota windows, template application, active probes/history, passive aggregation/matrices and user/admin data differences. Affiliate rebates/transfers/withdrawals and user-facing transfer must be atomic and auditable. Implementation `service/wire.go:982-999,1047-1100`; `handler/channel_monitor_v2_handler.go`; `service/affiliate_service.go`.

### 2E. Payments — 36

Source `server/routes/payment.go:39-133`. All **not implemented**. Prefix `/api/v1/payment`:

```text
GET /{config,checkout-info,plans,limits}      JWT + user guard + panel limit
POST /orders
POST /orders/verify
GET /orders/my
GET /orders/:id
POST /orders/:id/{cancel,refund-request}
GET /orders/refund-eligible-providers
POST /public/orders/{verify,resolve}         anonymous; legacy verify IP-limited/fail-open
GET,POST /webhook/easypay
POST /webhook/{alipay,wxpay,stripe,airwallex}  signed provider callbacks, no JWT
```

Prefix `/api/v1/admin/payment` (admin auth, audit, compliance, panel limit):

```text
GET /dashboard
GET,PUT /config
GET /orders
GET /orders/:id
POST /orders/:id/{cancel,retry,refund,refund/query}
GET,POST /plans
PUT,DELETE /plans/:id
GET,POST /providers
PUT,DELETE /providers/:id
```

Implementation: `handler/payment_handler.go`, `payment_webhook_handler.go`, `handler/admin/payment_handler.go`; `service/payment_service.go:21-180` and split payment service files; `backend/internal/payment/`; schema `ent/schema/payment_{order,provider_instance,audit_log}.go`, `subscription_plan.go`. Cover recharge/subscription orders; provider instances/load balancing and encrypted configuration; amount/currency separation; resume-token recovery/legacy persisted state; fulfillment retries; expiry; refund requested/pending/partial/failure states; provider signature/replay/idempotency and exact-once financial effects. A webhook 200 with no fulfillment is not implementation.

### 2F. Model plaza — 1

`GET /api/v1/model-plaza` — **not implemented**. Source `server/routes/model_plaza.go:23-28`; handler/service `model_plaza_handler.go`, `model_plaza_service.go`. Public-IP limit + optional JWT + backend-mode guard; disabled/require-auth gates fail closed; visible groups/models and personal rates vary by identity. It is not the same contract as `/v1/models`.

### 2G. MCP management transport/OAuth — 9

Sources `server/routes/mcp.go:19-55`; consent/grants in section 2C. All **not implemented**.

```text
POST,GET,DELETE /api/v1/mcp
GET /.well-known/oauth-protected-resource/api/v1/mcp
GET /.well-known/oauth-protected-resource
GET /.well-known/oauth-authorization-server
POST /api/v1/mcp/oauth/{register,token,revoke}
```

Implementations: `backend/internal/managementmcp/{catalog,server}.go`, `handler/mcp_oauth_handler.go`, `service/mcp_oauth_service.go`. Preserve Streamable HTTP protocol/session handling, authenticated filtered tool catalogue and allowed origins; OAuth public-client registration, discovery/resource/audience validation, browser consent, PKCE, access/refresh/revoke/grant lifecycle; transport and OAuth rate limits fail closed and aggregate IPv6 /64 (`mcp.go:15-17`). Dispatch uses the same ownership, audit, compliance and step-up policies as normal API routes, never a permission bypass.

Catalogue source `managementmcp/catalog.go:85-150` currently names 37 tools (14 user + 23 admin), not 37 extra HTTP routes:

```text
user_{get_profile,get_platform_quotas,list_groups,list_channels,list_api_keys,
      get_api_key,create_api_key,update_api_key,delete_api_key,list_usage,
      get_usage_stats,get_dashboard,list_subscriptions,get_subscription_summary}
admin_{get_dashboard,list_users,get_user,update_user,update_user_balance,
       list_groups,get_group,create_group,update_group,delete_group,list_accounts,
       get_account,update_account,set_account_schedulable,clear_account_error,
       list_usage,get_usage_stats,list_subscriptions,get_subscription,
       assign_subscription,extend_subscription,revoke_subscription,get_ops_overview}
```

Keep schema restrictions, omitted existing key secrets/one-time created key disclosure, destructive annotations and required idempotency keys (`catalog.go:152-192`).

### 2H. Core gateway and protocol aliases — part of gateway total 125

Source `server/routes/gateway.go:32-85,202-261,370-409,492-527`. Prefix `/v1`:

```text
GET /sub2api/billing
POST /messages
POST /systemone
POST /messages/count_tokens
GET /models
GET /models/:model
GET /usage
POST /live
GET /live/:call_id
POST /responses
POST /responses/*subpath
GET /responses                        WebSocket
POST /alpha/search
POST /chat/completions                partial ONLY at this /v1 path (section 1)
POST /embeddings
```

Explicit aliases, root and Codex paths:

```text
POST /responses
POST /responses/*subpath
GET /responses                        WebSocket
POST /alpha/search
GET /models
GET /models/:model
POST /messages/count_tokens
POST /chat/completions                not implemented (root alias)
POST /embeddings
POST /backend-api/codex/realtime/calls
GET /backend-api/codex/:call_id
POST /backend-api/codex/responses
POST /backend-api/codex/responses/*subpath
GET /backend-api/codex/responses       WebSocket
POST /backend-api/codex/alpha/search
GET /backend-api/codex/models
GET /antigravity/models
POST /antigravity/v1/messages
POST /antigravity/v1/messages/count_tokens
GET /antigravity/v1/models
GET /antigravity/v1/usage
```

All except the marked partial `/v1/chat/completions` are **not implemented**. Important concrete behavior:

- Messages/Responses/chat dispatch by group/platform and composite resolution, not a single fixed upstream. Original chat validates model/stream, policy, group/fallback restrictions, moderation, user concurrency, billing eligibility and inflight reservations before forwarding: `handler/gateway_handler_chat_completions.go:19-174`.
- Responses wildcard is guarded; only explicitly forwardable subpaths and input-token paths accepted (`gateway.go:169-200`, `service/upstream_path_guard.go`). A wildcard does not authorize arbitrary upstream path injection. Cover `/responses/compact` and `/responses/input_tokens` against exact policy.
- `/models` distinguishes ordinary OpenAI listing from Codex `format=codex` / `client_version`; retrieve-one does not select a manifest (`gateway.go:74-85,228-230`). Preserve pinned models, account/group visibility, allowlist and client identity refresh.
- `/sub2api/billing` is intentionally registered before model allowlist/composite/group-required middleware (`gateway.go:208-214`); preserve key-billing discovery even when inference admission differs. Handler `gateway_key_billing.go`.
- API-key authentication supports original provider-specific shapes; forced Antigravity routes must only schedule that platform. All aliases must share guards/error envelopes/body limits, not bypass admission.
- Embeddings has an explicit OpenAI-only platform gate; SystemOne is a separate protocol; Live and Responses WebSockets are not plain SSE.

### 2I. Images, videos, voice, search and Seedance — remaining gateway routes

Sources `gateway.go:89-168,262-344,379-383,423-490`. All **not implemented**.

The following relative paths are registered at **both** prefixes `/v1` and `""` (empty/root), so each line expands twice:

```text
POST /images/generations
POST /images/edits
POST /images/generations/async
POST /images/edits/async
GET /images/tasks/:task_id
POST /videos
POST /videos/generations
POST /videos/edits
POST /videos/extensions
GET /videos/generations/:request_id/content
GET /videos/edits/:request_id/content
GET /videos/extensions/:request_id/content
GET /videos/generations/:request_id
GET /videos/edits/:request_id
GET /videos/extensions/:request_id
GET /videos/:request_id
GET /videos/:request_id/content
POST /tts
POST /stt
POST /custom-voices
GET /custom-voices
GET /custom-voices/:voice_id/audio
GET /custom-voices/:voice_id
PATCH /custom-voices/:voice_id
DELETE /custom-voices/:voice_id
GET /realtime                         Grok voice WebSocket
POST /web_search
POST /x_search
```

Batch images exist at **`/v1` only** (`gateway.go:267-276`):

```text
POST /images/batches
GET /images/batches
GET /images/batches/models
GET /images/batches/:id
GET /images/batches/:id/items
GET /images/batches/:id/items/:custom_id/content
GET /images/batches/:id/download
POST /images/batches/:id/cancel
DELETE /images/batches/:id
DELETE /images/batches/:id/outputs
```

Seedance tasks exist at **all four prefixes `/api/v3`, `/v3`, `/v1`, `""`** (`gateway.go:379-383`):

```text
POST /contents/generations/tasks
GET /contents/generations/tasks/:task_id
DELETE /contents/generations/tasks/:task_id
```

Business obligations: OpenAI/Grok image platform gates; multipart edits, actual image-count/size/output usage pricing; asynchronous task ownership, object-store output references and billing recovery; durable batch items/events, cancellation, downloads and cleanup; Grok generation/status/content ownership with composite behavior; edits/extensions have narrower platform gates than generation; media eligibility; binary/TTS/STT/custom voice CRUD/realtime; standalone search costs; Seedance platform/task path and response semantics. Sources `handler/{batch_image_handler,openai_gateway_handler}.go` and split media handlers; `service/wire.go:104-112,703-727`; `service/batch_image_billing_{hold,recovery}.go`; `service/{image_billing_count,video_billing,billing_service}.go`. Do not infer support merely because a provider speaks OpenAI JSON.

### 2J. Native Gemini and explicit cache resources — remaining gateway routes

Sources `gateway.go:346-368,513-527`. All **not implemented**. Prefix `/v1beta`:

```text
GET /models
GET /models/:model
POST /models/*modelAction
POST /cachedContents
GET /cachedContents
GET /cachedContents/:cacheID
PATCH /cachedContents/:cacheID
DELETE /cachedContents/:cacheID
```

Prefix `/antigravity/v1beta`:

```text
GET /models
GET /models/:model
POST /models/*modelAction
```

Native wildcard covers provider actions parsed from `{model}:{action}` (including generation/streaming/counting as supported by handler policy), not arbitrary forwarding. Google-style auth/errors, model allowlist/conflicting fields, composite/forced-platform and body limits apply. Explicit cachedContents are gateway-managed IDs with account binding; local list/get, bound-account patch/delete, expiry and usage/billing must be preserved. `handler/{gemini_v1beta_handler,gemini_cached_contents_handler}.go`; `service/wire.go:652-656`; `service/gemini_cached_content.go`.

## 3. Backend/core business feature matrix beyond route existence

**Current execution map.** [Six module plan](RUST_REWRITE.md#six-delivery-modules-current-plan). Track only the six module deliveries. The route inventory and F-numbers remain comparison references, not a queue of separate releases. These are family-level defaults, **not** 743 audited route verdicts. A higher-risk decision overrides a lower one.

| Primary owner | A: critical boundaries, preserve tests and Go comparison | B: required workflows, preserve tests and Go comparison | C: direct port together, then compare only the indicated presentation logic |
|---|---|---|---|
| M1 Runtime/data | F02, F33 | — | Non-sensitive config help strings |
| M2 Identity/user center | F03–F07, F29 | User-facing workflows from F18, F20, F27, F32 after authorization | Labels, DTO display-only mappings and localized fallback strings |
| M3 Usage/settlement | F16–F19, F24 | F20 (ownership and cost computations remain A) | Chart legends and column labels, not amounts or bucket boundaries |
| M4 Gateway/providers | F10, F12–F15, F21–F23 | F09, F11 (dispatch, allowlists, accounting and authorization remain A) | Descriptive platform metadata, not routing or price aliases |
| M5 Admin/extensions | F08, F25, F28 | F27, F32 (any private data, active targets, funds or writes remain A) | Read-only view labels and cosmetic sort names |
| M6 Operations/release | F30, F31 | F01, F26, F34 (secrets, operational actions and security headers remain A) | Help text, display aliases and unprivileged status wording |

C is a subset of leaves, never a whole credential, financial or administrative family. Review nullability, empty values and Go/Vue serialization together after porting. Counts below distinguish mounted from verified.


These are **feature families**, intentionally not added to endpoint counts. Source paths are relative to `backend/internal` unless beginning `rust/` or `ent/`. All are required by the no-cut-features target, even if the UI does not exercise every branch.

| ID | Required behavior and reference | Rust status / missing evidence |
|---|---|---|
| F01 | Unchanged Vue contracts: response envelope, DTO field names/nullability, pagination/filter/sort/date formats, errors, cookies, security headers, static SPA/deep links, public settings injection/cache invalidation. `server/router.go:40-90`; `pkg/response/`; `web/`; `handler/page_handler.go`. | **partial**: selected auth/profile, public settings, group and API-key routes have focused tests; no full Vue workflow, route coverage, SPA serving or end-to-end frontend acceptance. |
| F02 | Setup/config: install lock/guard, DB/Redis connectivity, migrations/initial admin, install completion/restart, original env/config defaults and operating modes. `setup/handler.go:19-63`; `config/`; `service/setting_service.go`. | **partial**: safe Rust-only JSON/CLI config, selected PostgreSQL panel settings, selected public-settings reads and fixed completed setup status exist; original config/env compatibility, installer, first-admin creation, Redis startup and full migration startup do not. |
| F03 | Browser authentication: bcrypt compatibility; JWT issuer/claims/expiry/version; refresh rotation/reuse family revocation, logout/revoke all, binding and trusted proxy semantics; password reset/verification; safe audit. `service/auth_service.go:26-113`; `server/middleware/{jwt_auth,session_binding}.go`. | **partial**: Password login uses Go-compatible bcrypt and JWT primitives, PostgreSQL profiles and an optional TOTP challenge. Password recovery has a local single-use reset flow restricted to eligible synthetic users. Mailbox verification uses loopback SMTP. Live CAPTCHA, durable refresh rotation and reuse revocation, distributed logout and complete audit coverage remain open. Explicit email binding, replacement and third-party removal are tested locally. Explicit revoke-all clears local refreshes and marks existing MCP grants revoked. Refresh rotation cannot outlive local user revocation. A bound access JWT with a different direct peer or normalized User-Agent triggers a 401, local family revocation and a best-effort security audit. Trusted proxy handling and shared session state are still missing. Login-time grant recovery is limited to existing owned dual-write email identities. OAuth flows remain separate. |
| F04 | Registration defaults, invite/promo/affiliate transactions, email domain/blacklist constraints, CAPTCHA providers and fail-closed feature settings. `service/auth_service.go:167-1983`; `service/wire.go:56-96,942-947`. | **partial**: HTTP validation, rejection gates and password account creation with Go-compatible inbox locks and basic signup defaults. Registration can consume a locally issued email code and atomically claim an invitation. Sending a code and signing up both check the domain quota. The signup transaction serializes non-allowlisted siblings. Signup grants default subscriptions before writing platform limits. Promo validation and transactional credits are covered locally. Signup profile initialization and optional inviter binding have local database coverage. Rebate settlement, withdrawals and live CAPTCHA verification remain pending. |
| F05 | LinuxDo/GitHub/Google/WeChat/OIDC/DingTalk login and identity-binding/pending flows; state/nonce/PKCE as applicable, redirect security, verified email/link collision, one-time completion, payment OAuth. Auth handlers listed in 2B; `ent/schema/{auth_identity,auth_identity_channel,pending_auth_session,identity_adoption_decision}.go`. | **partial**: removal of existing LinuxDo, OIDC, WeChat and DingTalk bindings is tested against local PostgreSQL. The user API and profile hints share a binding URL builder. Vue constructs its own URL and separately requests a bind cookie. HTTP tests cover binding-cookie issuance, LinuxDo GET/POST login initiation, binding initiation, callback validation, loopback-only mock token and userinfo requests, subject mapping, isolated pending issuance for binding, existing-owner login and unlinked account selection, a shared existing-account suggestion from send-code and create-account without proof or mail, verification delivery to an explicitly pinned local capture for new synthetic addresses, reversible mailbox proof with a shared failure limit, invitation and inbox eligibility checks, synthetic signup with a captured code and working token rotation, bind-login browser and fixture password checks with rollback-only adoption and first-bind rewards, read-only exchange validation including current account and ownership checks for fixture logins, isolated login with independent profile choices and a usable local access/refresh pair, the LinuxDo binding suggestion prompt, isolated binding with independent name and avatar choices, profile readback and logout. Pending logout checks both deadlines and the browser key, serializes consumers and removes completion credentials within PostgreSQL. All six providers have registration forms and callback paths. GitHub, Google, OIDC, DingTalk and WeChat require an in-process fixture to start or validate a callback. Even valid fixture callbacks end at `OAUTH_EXCHANGE_UNSUPPORTED` (501). WeChat payment continuation uses a separate injected double and places no order. LinuxDo bind-login can commit after an optional TOTP challenge only under a separate fixture switch. Live exchange, userinfo, ordinary pending issuance and completion, browser acceptance, live login and non-fixture binding persistence remain open. |
| F06 | TOTP enrollment/enable/disable, verification-method/email challenge, step-up session grants and fresh-TOTP clear audit, passkeys/WebAuthn challenge/sign counter/origin/RP ID/ownership. User routes + corresponding services/handlers. | **partial**: TOTP status and verification method, plus password and local email verification for setup and disable. Step-up protects legacy administrator key revocation. Passkey listing, rename, removal and the four WebAuthn ceremony operations have local coverage. Registration checks the password and stores the verified credential. Discoverable login verifies the assertion against the stored credential and commits the credential update before publishing refresh state. Challenges are process-local. Real browser and authenticator acceptance, shared state, remote email delivery, fresh-TOTP audit clearing and other step-up consumers remain open. |
| F07 | User/key CRUD and ownership; custom key syntax/non-oracle rejection; tombstone deletion; IP/CIDR rules, expiry/status, lifetime quota and 5h/1d/7d windows; atomic limited field updates; L1/L2/negative caches, invalidation pub/sub and health/failover. `service/api_key_service.go:29-202`; `server/middleware/api_key_auth*.go`. | **partial**: owner-scoped PostgreSQL key CRUD, custom-key syntax and collision non-oracle responses, active subscription-group authorization, IP/CIDR ACLs, expiry/quota/rate-limit configuration and current-window gate exist with focused HTTP/DB tests. Shared Redis cache/invalidation, pending-cost checks/usage updates and full original API-key admission behavior remain pending. |
| F08 | Admin scopes/capability keys, rotation/revoke/deleted-record state, scoped account/group-model/statistics behavior, fail-closed default deny, deployment compliance + audit + step-up. `server/routes/custom_admin_keys.go`; `server/middleware/{admin_auth,admin_compliance,step_up}.go`; `handler/admin/custom_admin_key*`. | **not implemented**. |
| F09 | Full platform registry: Anthropic, OpenAI, Gemini, Antigravity, Grok, Kimi, Zhipu, DeepSeek, MiniMax, OpenCode, TypeSafe/Jev, Command Code, Cline, Ollama Cloud, plus Composite grouping. `domain/platforms.go:37-53,106-132`. | **not implemented**. Generic loopback JSON relay is not proof of any production provider. |
| F10 | Protocols: Messages, Chat, Responses, native Gemini, SystemOne; streaming/nonstream/tool calls/multimodal/reasoning/cached usage, count_tokens/input_tokens, compatible transforms, client-specific Codex/Claude policies, responses path safety. `handler/gateway_handler*.go`; `service/{gateway_service,openai_gateway_service,gemini_messages_compat_service,antigravity_gateway_service}.go`. | **partial** raw chat local mock and standalone SSE/usage helpers only; no reachable cross-protocol conversion/accounting. |
| F11 | Model discovery: public/assigned/account models, allowlists, alias/wildcard mappings, upstream sync preview, Codex manifests/version negotiation/pins/identity updates, response-vs-request billing-model choice. `server/routes/gateway.go:74-85`; `service/wire.go:417-438`; model listing handlers/tests. | **not implemented**. |
| F12 | Scheduler: user/group/account concurrency, wait bounds, distributed slots/leases/cancellation; priorities/load factors, availability/threshold/quota/expiry, sticky sessions/digest/session caches, fallback/profit veto, retry/429/529 cooldowns, temporary unschedulable and snapshot invalidation. `service/wire.go:409-532`; `handler/{failover_loop,composite_pool_attempt_policy,gateway_inflight_reservation}.go`; scheduler services. | **partial** local request semaphore/byte admission only, no account scheduling or distributed state. |
| F13 | Composite routes: single/pool, cross-platform dispatch/attempt policy, per-request platform pin, endpoint capability/model admission, fallback/continuation/sticky writeback, account scope and quota platform. `server/routes/gateway.go:531-935`; `handler/composite*.go`; `service/composite_route_resolver.go`. | **not implemented**. |
| F14 | Upstream auth/lifecycle: OAuth/setup-token/API-key/upstream/Bedrock/service-account; token refresh locks/on-demand+background refresh, secrets encryption/redaction, providers' privacy/tier/quota/referral/reset/import/sync and proxy fallback. `service/wire.go:99-389`; account/token-provider/OAuth services. | **not implemented**. |
| F15 | Transport/security: shared pools, proxy routing and expiry/fallback, TLS fingerprint profiles, headers/client identity, cancellation, first-byte/body/idle/total deadlines, bounded bodies/events, duplicate field rejection, ingress abuse protection, request ID/error formats. `server/middleware/`; `service/upstream_path_guard.go`; `handler/endpoint.go`. | **partial** bounded local transport/deadlines/RAII/pool/error redaction. No full original security/middleware/provider proxy policy. |
| F16 | Pricing: default/remote/fallback catalogue, channels/model mapping, user/group/account multipliers; service tiers fast/flex/ultrafast, reasoning multipliers, cache durations, image input/output, long context, token/per-request/image/video/audio/search pricing and response model selection. `service/billing_service.go:97-220` and cost functions; `model_pricing_resolver.go`, `image_billing*`, `video_billing*`. | **not implemented** as pricing engine. Numeric normalization is not pricing. |
| F17 | Durable settlement: reported usage extraction; one atomic/idempotent billing command effects on user balance/subscription/key lifetime/key windows/account quota, usage log + fingerprint conflicts/replay protection, inflight hold release, worker backpressure/retry/recovery and no silent lost billing, platform quota cache/flusher. `service/gateway_usage_billing.go:39-200`; `usage_billing.go`, `usage_billing_lane.go`, `usage_record_worker_pool.go`, repository settlement code. | **partial** tested local-only transaction effects now cover balance/subscription/key/account quotas and scheduler outbox. No HTTP-to-SQL settlement, usage-row insertion or crash-recoverable billing journal yet. **Blocks all production relay.** |
| F18 | Subscription/redeem/promo: assign/extend/revoke/restore/bulk, quota windows/progress/expiry, default signup grants, plan purchases and concurrent one-use redemption with transactionality. Routes 2B-2E; relevant services; `service/wire.go:447-455`. | **partial**. Local PostgreSQL coverage includes signup grants, promo credits, subscription views, one-use redemption and owned history. Admin bulk actions, full entitlement lifecycle and purchases remain open. |
| F19 | User/platform quotas and modes: daily/weekly/monthly windows, per-group user RPM, group rates, public/exclusive visibility, simple-mode key-window-only accounting vs standard/subscription behavior, forced/composite platform billing. `service/billing_cache_service.go`, `gateway_usage_billing.go:87-135`, `user_platform_quota_flusher.go`, backend-mode middleware. | **partial**. Owner-scoped quota reads, signup snapshots and group visibility and rates have local coverage. Enforcement across modes, distributed counters, flushes and settlement remain open. |
| F20 | Usage/history/dashboard: ownership, tokens/cost breakdown, error drilldown, filters/date/timezone/pagination, batch lookups/rankings, aggregate backfill and safe cleanup cancellation. Usage/dashboard handlers, `service/wire.go:393-407`. | **partial**. Authenticated usage list and detail, statistics and dashboard reads, user error drilldown and daily key usage have real PostgreSQL coverage. Distributed limits, admin rankings, aggregate maintenance and cleanup are pending. |
| F21 | Async/batch image and generated media lifecycle: durable holds/jobs/items/events/output store, restart recovery, cancellation/delete distinctions, ownership, binary/download streaming, TTL cleanup and all media pricing. Section 2I; batch/image/video services. | **not implemented**. |
| F22 | Grok voice/realtime/search/Live/Responses WebSockets; bidirectional flow control, session affinity, auth, cancellation, usage and platform capability gates. Section 2H/2I; relevant openai/grok handlers/services. | **not implemented**. |
| F23 | Gemini explicit caches: gateway ID/account binding/TTL, CRUD ownership and replay/retry/billing behavior, native action errors, Antigravity forced routes. Section 2J; cached-content/native handlers/services. | **not implemented**. |
| F24 | Payments: every configured provider, signatures, encryption, provider selection, signed resume, webhook replays, exact-once fulfillment/refund/partial pending and currency separation, background order expiry. Section 2E; payment services; `service/wire.go:1018-1044`. | **not implemented**. |
| F25 | Moderation + independent prompt audit: endpoint/model/user policy, dedupe/flag hashes, API-key moderation tests, bans/unban, fail modes, bounded recording and retention, immutable audit context/redaction. Section 2D; `securityaudit/`; moderation/audit services. | **not implemented**. |
| F26 | Ops: metrics, concurrency/QPS WebSocket, availability, errors/upstream/request correlation/resolution, alerts/silences/email, log ingestion/health/cleanup and dashboards/retention. Section 2D; ops services and `service/wire.go:534-604,680-691,748-801`. | **not implemented**. |
| F27 | Channel monitor V1 active probes/templates/schedules/history/quota + V2 passive dimension aggregation/visibility/errors/users with feature and mode gates. Section 2C/2D; `service/wire.go:1047-1100`. | **partial**. Two V1 status reads and six V2 views have local projection and feature gate coverage. Active probes, templates, scheduling and admin management remain open. |
| F28 | Local-process plugins: package validation/upload/encrypted config/process supervision/status/test, account directory/hooks/IPC/KV, ephemeral UI assets/sessions. Section 2D; `service/wire.go:182-187`; plugin services. | **not implemented**. |
| F29 | Email and notifications: SMTP, localized template overrides/preview/restore, bounded queue, verification/binding/notify toggles/unsubscribe, low-balance/subscription/ops scheduled reports and deduplication. `service/wire.go:51-54,447-455,680-691,1023-1028`; notification services. | **partial**. Verification and binding use numeric loopback SMTP without TLS or authentication. Notification, password reset and pending OAuth mail require synthetic recipients and a pinned capture. Preference changes and signed opt-out persist. Remote SMTP, localized templates, distributed delivery, scheduled reports and deduplication remain open. |
| F30 | Backup/data management: source profiles/agent jobs/S3 encryption/tests/schedules/restore locks/download security; shared image storage config, cleanup and failure recovery. Section 2D; backup/data services. | **not implemented**. |
| F31 | System update/check/rollback/restart/version and operation locks; scheduled account tests/provider version sync; account/proxy/subscription expiry; timing wheel/leader election/idempotency cleanup. `service/wire.go:393-532,635-691`; system handler. | **partial** Rust CLI version/config check only. No baseline admin lifecycle or worker system. |
| F32 | Affiliates/attributes/announcements/custom pages: invitations/rates/rebates/transfers/withdrawals, attribute definitions/ordering/values, visibility/read status, markdown/images and custom-menu/CSP settings. Sections 2A-2D; corresponding schemas/services. | **partial**. Local tests cover affiliate profile and quota transfer, selected redemption rebates, announcement visibility and read state. Withdrawals, general rebate settlement, attribute management, custom pages and admin workflows remain open. |
| F33 | PostgreSQL/Redis compatibility: migrations/schema versions/secrets, original IDs/nullable fields/soft deletes/history, atomic finance constraints, bounded pools, cache invalidation/reconnect, startup/shutdown drains and persisted upgrade/rollback safety. `ent/schema/`; repositories/migrations; `server/http.go`; service wiring. | **partial** PostgreSQL billing boundary plus local-only Rust migration library: all306 original SQL files embedded/applied/reopened,20 focused real migration tests and15 real billing tests passed separately. No setup/startup wiring, real-user data import/rollout, Redis integration or complete lifecycle recovery acceptance yet. See `RUST_DB_VALIDATION.md` and `rust/migrations/README.md`. |
| F34 | Operational CLI and startup compatibility: original -setup/-version/AUTO_SETUP and wizard; DB-backed admin token utility, offline profit/admission preview and bounded ingress-log cleanup. `backend/cmd/server/main.go:59-90`; `cmd/{jwtgen,profit-preview,cleanup-ingress-reject-logs}/main.go`. Preserve H2C/header/body/deadline configuration from `server/http.go:113-165`. | **not implemented** beyond the limited Rust CLI. |

## 4. Must-cover integration acceptance plan

**All tests below are required work, not passing results.** Existing Rust test source was read but no test suite was executed by this audit. Do not upgrade a feature to VERIFIED merely because a newly written test name exists. Record exact invocation, behavioral RED (when implementing), GREEN, fixtures, backend SHA, Rust SHA, platform, dependency versions and captured assertions. Use only local synthetic fixtures/mocks and disposable databases/caches; never production credentials or deployment.

### Global gates applying to every ledger endpoint

1. **A00 — Baseline lock/count reconciliation.** Verify original checkout identity against pinned commit. Generate/inspect original router method/path list including loop expansions and conditional modes; compare against the 740 normal / 743 union inventory. Reconcile differences explicitly, never silently drop endpoints. Also compare the MCP catalogue (37 tools) and every settings DTO field. Pin fixtures to the verified baseline.
2. **A01 — Route and Vue-contract conformance.** For **each** method/path pattern above, instantiate representative IDs/wildcards and test allowed method, content type, status, body envelope/field/nullability/defaults, validation error and not-found/deleted state; add query/filter/sort/pagination/timezone cases where supported. Replay real **synthetic** Vue API requests against original Go and Rust with equivalent fixtures; compare canonical response semantics, excluding explicitly documented nondeterministic fields. Unchanged Vue build must login, navigate and perform operations without frontend shims.
3. **A02 — Authorization matrix for every route.** Anonymous, expired/malformed/revoked JWT, user A, user B, admin, root admin key, restricted/scoped admin keys and revoked keys. Assert ownership/row filters and forbidden side effects, not just HTTP status. Include public endpoints, plugin capability URLs, MCP dispatch, media downloads, page visibility and payment resume tokens. No wildcard, alias, GET mutation, binary route or conditional registration may bypass policy.
4. **A03 — Validation and mutation invariants.** Absent vs null vs zero vs false vs empty/unknown fields; bounded arrays/IDs/text and oversize bodies; malformed JSON/multipart; duplicate conflicting model/stream fields; Unicode and decimal boundaries. For mutations assert intended persisted fields changed **and unrelated concurrently updated balances/usage remained unchanged**. Fault-inject commit/connection failure and assert atomic rollback.
5. **A04 — No-Go closure gate.** Run Rust with no Go listener/process/binary dependency and no forwarding fallback. Every accepted business call must execute Rust core; denied unsupported paths must be explicit and may not return fake successful empty data. In production-mode readiness assert DB/Redis/migrations/settlement/workers/required services health; mock-only mode must remain unready. Preserve health liveness separately.

### Domain scenarios

| Test ID | Integration acceptance assertions / coverage |
|---|---|
| A05 Setup/config | Fresh DB/Redis install, invalid connection fields, existing install forbids mutation, concurrent install exactly one initial admin, interrupted install retry, status transition and unchanged Vue wizard; env/config precedence, modes and secret-redacted errors. F02/F33. |
| A06 Browser auth | bcrypt passwords imported from Go; register/email verify/invite/promo/captcha success/failure; default grants exactly once; login/2FA; access expiry/version; refresh rotation, replay family revocation, logout and revoke-all; password change/reset invalidates old sessions; trusted-proxy/IP+UA binding compatibility; Redis outage fail-closed auth rate limits. F03/F04. |
| A07 OAuth identities | Local fixture for **each of six providers**, GET/POST start, valid callback, invalid/replayed state/nonce/code, denied consent, existing/new email collision, pending exchange/send-code/create/bind, wrong-user binding and unbind-last-credential safeguards; provider disabled/backend mode/captcha policy; WeChat payment OAuth. Persist/restart mid-flow. F05. |
| A08 2FA/passkeys/admin sudo | TOTP clock windows, wrong/expired challenge, concurrent enable/disable, email verification-method fallback, per-session step-up expiry/revocation; audit clear requires fresh TOTP even with existing sudo grant. WebAuthn RP/origin/challenge/signature/counter and other-user rename/delete rejection. F06/F08. |
| A09 Key lifecycle/caches | Create/list/get/update/delete/custom-key collision oracle; owner isolation; no secret in metadata/MCP/logs; IP allow/deny and IPv6/CIDR; active/inactive/expired/quota exhausted; 5h/1d/7d boundaries and reset; concurrent edit+settlement does not lose counters; deletion tombstone disallows immediate stale-cache use; two instances pub/sub invalidation, disconnect/reconnect and auth-lookup overload/negative-cache bounds. F07. |
| A10 Admin capabilities/compliance | Constrained-key allowed account/group-model/statistics operations and **deny every other route/method**; resource scope on batch/import/nested IDs; rotate/revoke/record-delete; session-only lifecycle, step-up sensitive exports and backups; unaccepted deployment compliance gates and audited acceptance. Secret exports/downloads require exact privileges. F08. |
| A11 Groups/users/quotas | CRUD/duplicate/sort/public/exclusive/custom groups; user group replacement migrates only intended keys; per-user rate/RPM overrides, quotas reset and platform/day/week/month boundaries; balance history and financial mutations idempotent; user attributes reorder/types/required values. F12/F13/F19/F32. |
| A12 Provider matrix | For **each registered platform** and each supported auth/account type, mock provider transcripts for success, refresh, expired/revoked credentials, scope/capability denial and no capacity. Verify exact path/headers/body, proxy/TLS/client identity, secret redaction and persisted account state. Include Bedrock/service account, Claude setup-token, Codex session/PAT, Grok SSO/password, Chinese coding/payg, Ollama and OpenCode usage probes. F09/F14/F15. |
| A13 Text protocols | For every supported Messages/Chat/Responses/Gemini/SystemOne dispatch pairing: stream/nonstream text, tools/tool results, reasoning, multimodal and cache details; fragmented UTF-8/SSE, LF/CRLF/multiline events, usage absent/null/invalid/late, truncation/error after first byte; count_tokens and input_tokens. Assert protocol fields/errors/finish reasons **and real usage recorded**, no invented usage. Preserve unknown pass-through fields only per baseline policy. F10. |
| A14 Models/aliases | Model list vs retrieve, Codex format/client_version negotiation/pins, missing/unknown/hidden models; allowlist applied before mapping/composite; model aliases/wildcards/catalogue sync/preview and client identity refresh; all root/Codex/Antigravity aliases share authentication/policy; forbidden Responses subpaths rejected without provider call. F10/F11. |
| A15 Scheduler/failover | Multi-account priorities/load/rate limits/quota/expiry; per-user/account concurrency on two instances; wait timeout/cancel before and after headers; sticky affinity/fallback/composite pool single and cross-family continuation; no duplicate selection/settlement; 429/529 cooldown/recovery/temp-unschedulable/profit-veto cases; slot release on client disconnect and dropped body. F12/F13. |
| A16 Pricing golden matrix | Cross-check exact baseline costs for token, per-request, image, video, audio/search; cached input/write duration splits, image input/output, service fast/flex/ultrafast, reasoning, long-context thresholds, response model choice, explicit zero override, user/group/account multipliers and channel mappings. Compare DB decimal values/fingerprints, NaN/overflow refusal; no float epsilon hiding wrong 8-decimal settlement. F16. |
| A17 Exact-once finance | Parallel identical request IDs/fingerprint: one usage row and one deduction; reused ID with changed payload/cost: conflict; DB rollback leaves all counters unchanged; retry after timeout/crash commits once. Check balance/subscription/key lifetime/key windows/account quota/platform quota and history jointly. Test inflight holds prevent overspend and always release; worker full/DB outage/shutdown/restart recover without silent lost billing; simple mode updates **only** intended key windows. This gates any remote billable relay. F17/F19/F33. |
| A18 Subs/redeem/promo | Single/bulk assign/extend/reset/revoke/restore/delete-alias, active/expired/revoked progress/summary; daily/weekly/monthly windows/timezones; concurrent code redemption exactly once with balance/subscription/quota variants; promotion limits/expiry and invitation use; signup/purchase retries do not duplicate entitlements. F04/F18. |
| A19 Usage/dashboard | Seed known successful/failed/upstream-failed/stream/media usage for two users/groups; every list/stat/trend/model/ranking/batch query agrees with DB and proper data scope; inclusive date/timezone boundaries, pagination/sort; snapshot aggregation/backfill idempotence and cleanup preview/cancel removes only intended data. F20/F26. |
| A20 Async/batch images | Submit generation/edit multipart/JSON, invalid model/storage/size, owner isolation, restart before/after provider completion, hold recovery and exactly-once cost. Batch custom-ID uniqueness/item events/partial failures/cancel; item content/download bytes, delete record vs outputs, TTL cleanup and S3 errors; no cross-key result access. Both root and /v1 async aliases; batch only baseline-mounted /v1. F21. |
| A21 Video/voice/search/live | All Grok videos creation aliases/status/content/edit/extension gate differences and composite behavior; media eligibility, retries/costs/content bytes; Seedance all four prefixes plus task get/delete/ownership. TTS/STT/custom voices full CRUD/audio, voice realtime and Responses WS + Live sideband bidirectional fragmentation/backpressure/cancel; search/X/alpha search usage/cost limits. F21/F22. |
| A22 Gemini caches/native | Native list/get/model:action success/unknown action/errors/Google-key variants, streaming/counting; explicit cache create/list/get/patch/delete/TTL, wrong owner and account binding/retry, account expired/deleted, billing and local IDs across restart; forced Antigravity never spills to another platform. F23. |
| A23 Payment providers | Fixture **EasyPay GET+POST, Alipay, Wxpay, Stripe, Airwallex** signatures and failure/replay/amount/currency checks. Multiple provider instances selection and encrypted masked config. Recharge/subscription fulfillment exactly once under webhook+verify race, resume-token tamper/expiry and legacy persisted-state lookup/rate-limit fail-open behavior; cancellation/expiry/retry/refund-request/full/partial/pending/failure/query convergence; refund deduction held/compensated once; no cross-currency aggregation. F24. |
| A24 Risk/audit | Moderation config and provider-key test/search; blocked/passed/repeated hash/user thresholds, unban/hash clear, disabled/failure modes; prompt audit independent endpoint probe/events/filter delete preview and runtime state; audit actor/request/IP/user-agent/redaction, sensitive reads/mutations/auth failures. Storage failure never leaks secrets or pretends success. F25. |
| A25 Ops/monitors | Known load -> metrics, QPS WS, alert rule/fire/silence/resolution/email and retention; request/upstream/system-log correlation, ingress/auth-cache health including degraded states. V1 active monitor templates/probes/history and scheduled results; V2 passive rollups/matrix/dimensions/model/user scope. Explicit enabled/disabled + v1/v2 gate matrix for user and admin endpoints. F26/F27. |
| A26 MCP | Discovery/resource audience, public registration/PKCE/consent/token/refresh/revoke and grant list/revoke; invalid redirect/origin/scope, replay and IPv6 /64 fail-closed throttles. All 37 tools validate schema and dispatch equivalent ownership/audit/step-up/idempotency; no secret echo, no arbitrary URL/method injection, revoked grant immediately unusable; POST/GET/DELETE transport/session semantics. F08/F10/F17. |
| A27 Plugins | Valid/invalid package/hash/path traversal rejection; upload/enable/disable/delete/process crash/restart/config test and secrets masking; bounded IPC/timeouts/KV/account-directory effects; UI token expiry/wrong plugin/path traversal and installation-state check. Verify no Go backend dependency. F28. |
| A28 Settings/email/pages | Round-trip **every** main settings DTO field with unchanged Vue; secret-mask preservation, defaults and update effects/cache invalidation/CSP/frame origins. SMTP failure/success, locale/event template preview/override/restore, verification/notify toggles/remove/unsubscribe, low-balance/subscription/ops notifications and dedup; announcements visibility/read-status, menu markdown/image admin/user visibility, symlink/traversal/oversize. F01/F29/F32. |
| A29 Backup/data/system | Local fake S3/agent: source/S3 profiles activate/test/jobs/schedule, credential encryption, backup list/delete/download expiry, restore interruption/locks/rollback safety and image-storage reuse/isolation; update/check/rollback/restart/version using local release fixtures and no real install/deployment. Scheduled tests/expiry/version sync/leader lock recovery on two instances. F30/F31. |
| A30 Durability/resource/security | Import a synthetic Go v0.2.28 database and start Rust without losing IDs/history/secret decryptability; migrations idempotent and failed migration safe. DB/Redis disconnect/reconnect, bounded pools/queues, shutdown drain and restart recovery; body/chunk/SSE event limits, slowloris/header/idle/total deadlines, compression/redirect/proxy policy, client cancellation, no token/PII in logs. Run measured local CPU/RSS/latency only after correctness, label raw evidence and do not equate configured ceilings with RSS. F15/F17/F33. |
| A31 Operational utilities | Local synthetic fixtures for server setup/auto-setup/version, admin-token issuance and revoked/deleted users, offline JSON profit preview and cleanup dry-run/cutoff/batch bounds. Wrong parameters must not start listeners or mutate data; preserve original H2C/header/deadline controls. F02/F15/F34. |

### Completion rule

A family is complete only when its full endpoint/variant set is reachable in Rust, persists and enforces the baseline business contract, passes the global and domain integration gates above with recorded evidence, and works with unchanged Vue **without Go**. Partial scaffolding and unsupported/fail-closed behavior are useful experimental progress, but must remain labelled partial/not implemented until those conditions are met.

## 5. Audit caveats and handoff

- Baseline commit identity, executable route enumeration and runtime behavior were **not** verified in this static audit. Normal 740 / mode union 743 are transparent registration-source counts with documented expansion rules, not generated runtime statistics.
- Source-verified Rust health is one small endpoint, not a percentage claim of equivalent backend complexity. `/readyz` deliberately says unready. The partial chat transport must remain local-mock-only until durable eligibility/pricing/settlement exist.
- Newly added Rust crates/modules in parallel work are not automatically covered; rerun source comparison and integration acceptance after lead integrates them. In particular, a future store implementation or admin handler must not retroactively make this snapshot look complete.
- Biggest missing domains: **database-backed browser/admin auth and the Vue control plane; durable billing/pricing/quotas; account scheduling/provider token lifecycle; all non-chat gateway protocols/media/WebSockets; payments/MCP/plugins/monitoring/backup background systems**.
- This audit did not modify Rust, original backend, Vue, manifests or lockfiles and made no network/CLI/test/deployment calls.
- Deliverable: `RUST_FEATURE_MATRIX.md`. Source files and original Go tests remain the authoritative detail for every field/edge case; the integration plan is a minimum gate, not permission to trim unlisted payload fields or original behaviors.
