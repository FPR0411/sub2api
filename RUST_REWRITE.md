# Rust 重构执行记录 / implementation contract

## Status

**开发进行中；尚不可替代生产版 Sub2API。**

This branch is a complete-backend rewrite effort, not a claim that a small proxy already implements all of Sub2API. Do not point experimental builds at a production database. Only publish pre-releases until compatibility and migration gates pass.

- Upstream: https://github.com/Wei-Shaw/sub2api
- Baseline: `v0.2.28`, commit `aa5d53fe81509314f371d53e3b3aa6495ac88b00`.
- Fork: https://github.com/FPR0411/sub2api
- Development branch: `rust-rewrite`.
- Original source remains in `backend/` and `frontend/` as reference. Rust runtime must not require the Go executable at final parity.
- License remains LGPL-3.0-or-later; original copyright and license notices are retained.

## Six delivery modules (current plan)

This supersedes the old P-series **delivery cadence**, not its evidence. Only six modules are tracked. Work within the active module can proceed in parallel in separate source areas; the integration owner wires it, runs the full gates together, repairs regressions and verifies one delivery. Do not repeat workspace builds, push or release for each endpoint. Use the [reference ledger](RUST_FEATURE_MATRIX.md) for paths and differences; a registered route or synthetic fixture is not proof of production compatibility.

**Current route ledger:** the union has **131/743** registered patterns: 3 focused common contracts, 128 partial auth/user/admin/gateway patterns, and 612 not registered. Older slice notes below retain their historical implementation counts; this line is authoritative for the current branch.

| Module | Primary scope | Required integrated evidence |
|---|---|---|
| M1 Runtime and data compatibility | F02, F33. Retain the existing local runtime, migrations, bounded pools and configuration baseline. | Local baseline available. Production setup, existing-data migration and recovery still require M6 acceptance. |
| M2 Identity and user center **(accepted locally; partial parity)** | F03–F07, F29. Auth and user routes, keys, profile, self-service reads/writes, notifications, user-facing subscriptions, announcements, channels, model plaza and monitor views. | Compare complete user journeys and Vue contracts, including denial, revocation, persistence, ownership, concurrency and cancellation. Distinguish mock-only, unsupported and working paths. |
| M3 Usage, settlement and payments | F16–F20, F24. Pricing, durable metering, subscriptions, credits, quotas and payment lifecycle; M2 consumes these contracts. | Reconcile amounts, retries, duplicate submissions, partial failures and database state with Go. No unrecorded billing. |
| M4 Gateway, scheduling and providers | F09–F15, F21–F23. Dispatch, upstream adapters, all protocol families, streaming and media. | Local upstream doubles, cancellation, resource limits, routing decisions and durable M3 settlement. |
| M5 Administration and extensions | F08, F25, F27, F28, F32. Admin API, scoped keys, policies, monitoring services, content, plugins, MCP and management workflows. | Capability isolation, audit, lifecycle and cross-module effects, including user-visible results. |
| M6 Operations, migration and release | F01, F26, F30, F31, F34. Compatibility closure, operational tools, backups, migration and release. | Disposable upgrade and rollback, original Vue, whole-stack local measurements and honest release notes. No deployment. |

The 34 families above name primary owners, not exclusive dependencies. M2 owns user-facing projections; M3 owns monetary state and M5 owns configuration and background management. All modules preserve the unchanged client and database contract throughout.

**A / B / C determines implementation depth, not completion or extra milestones.**

- **A — critical:** identity, permissions, secret handling, account isolation, monetary changes, durable writes, concurrency and migration. Keep behavior-first tests, Go comparison and failure-path checks, including actual isolated PostgreSQL when applicable.
- **B — required product behavior:** common workflows, user-visible lists, filtering, pagination, validation and integration. Keep behavior-first tests and Go/Vue comparison, batching related cases in a shared fixture.
- **C — peripheral:** presentation-only labels, static lookup values, display projections and equivalent aliases behind an already verified boundary. Port these directly as a group, then compare outputs including null/empty/default cases. A mismatch gets a regression test. No weakening authorization, availability gates, limits or billing. Mixed-risk handlers keep the highest applicable grade for each shared decision; read-only is not automatically C.

During development run only affected checks. Keep a single module-level record of the real results, gaps and fixes. Use the delivery gates below once assembled. The old P identifiers remain for historical traceability only.

## User acceptance constraints

1. Prioritize low idle usage and memory bounded by configured workload budgets.
2. Run functional and **whole-stack** resource validation on the local machine, never deploy a test to the user's servers.
3. Publish source and honestly labelled GitHub pre-releases for community testing.
4. No fabricated memory savings, no passing off application-only measurements as total PostgreSQL/Redis/application usage, no comparison of unequal functionality as a win.
5. Preserve existing API keys, authentication, account capabilities, subscription/billing semantics, database data and admin functionality through tested migration.
6. Resource admission must not silently drop billable work. Decline excess work before forwarding, or fail explicitly and record reconciliation requirements.

## Structure

- `rust/resource/`: shared, byte-counted RAII reservations. It measures reserved payload bytes, not entire process RSS.
- `rust/protocol/`: bounded incremental SSE framing and usage parsing; transport cancellation and protocol conversion must be covered separately.
- `rust/server/`: async HTTP entry point, security/configuration validation, admission, forwarding and diagnostics.
- Persistence, account scheduling, billing, admin routes and provider adapters will be added behind explicit interfaces. No permanent dependency on the old Go HTTP backend.

Single-process modular Rust service is the default; do not create extra services merely to look modular. Keep the Vue frontend and the existing PostgreSQL schema initially. Decide optional Redis/single-node coordination only after compatibility tests; do not remove a safety boundary to reduce the footprint.

## Historical phase crosswalk (not the delivery queue)

Work is tracked by **closed deliverables**, not by edits or test-count percentages. A phase closes only when its exit checks pass; later work must not re-open it unless a regression or newly discovered baseline behavior is recorded against that phase. Only the active cursor below is worked on at a time. Detailed route and business acceptance cases remain in `RUST_FEATURE_MATRIX.md`; data-specific contracts/evidence remain in `RUST_DATA_COMPATIBILITY.md`, `RUST_DB_VALIDATION.md`, and `RUST_FOUNDATIONS_VALIDATION.md`.

| Phase | Scope and exit condition | State |
|---|---|---|
| P0 — frozen baseline and compatibility ledger | Pin the exact Go/Vue baseline; enumerate endpoint patterns and feature families; record current Rust route coverage, major config families and data/migration risks. | **Closed** — source identity checked against the pinned commit; current route delta and config/data boundaries recorded in `RUST_FEATURE_MATRIX.md`. |
| P1 — bounded runtime foundation | Safe experimental config, bounded request/response/SSE handling, admission/cancellation and deterministic loopback mock behavior; explicitly keep production relay off. | **Closed for this boundary** — the loopback/mock path is tested. Slow-connection and whole-service hardening are intentionally reserved for P7, not silently treated as done. |
| P2 — PostgreSQL compatibility substrate | Original migration semantics and reusable bounded DB/repository/transaction primitives verified with disposable PostgreSQL; no production data or rollout claim. | **Closed for this substrate only** — all 306 original SQL migrations and focused store primitives have local test evidence. Application startup migration, remote-DB/TLS policy and existing-data rollout remain P7 gates. |
| P3 — identity and user self-service APIs | Complete each authenticated user workflow against original ownership, DTO, pagination, errors and persistence contracts; close one endpoint family before advancing. | **In progress** — auth/profile, key and group routes are partial. Usage and platform quota reads, local authenticated rate limits, self-service profile writes, password changes, TOTP reads and login with TOTP have passed focused checks. P3.16 covers successful login activity. |
| P4 — durable usage and billing integration | Join provider usage extraction to idempotent PostgreSQL settlement, usage-log writes, retry/reconciliation and quota/window updates; prove no billable work is silently lost. | Not started end-to-end — tested billing repository primitives are not connected to HTTP requests. |
| P5 — account scheduling and production provider gateway | Account selection/locks/failover, credentials and OAuth refresh, then protocol/provider adapters behind the P4 billing gate. No real provider calls during tests. | Not started — current gateway is loopback mock only. |
| P6 — remaining user/admin/business surface | Finish user APIs, admin scopes and workflows, subscriptions, payment, monitoring, audit, backup, MCP/plugin and background-job parity, or document any deliberate unsupported capability. | Not started. |
| P7 — migration, hardening and release acceptance | Test startup/upgrade/rollback on disposable copies; whole-stack resource and recovery acceptance; unchanged Vue end-to-end; publish only an honestly scoped pre-release. | Not started; no deployment is authorized. |

### Closed cursor — P3.1 user usage-list core

Added authenticated `GET /api/v1/usage` with page/limit pagination, `created_at DESC,id DESC`, owner-scoped count and rows in a read-only Repeatable Read transaction, and a bounded regular-user projection. Unsupported filters return explicit `400`; they are not silently ignored. Evidence: RED/GREEN and exact checks in `RUST_FOUNDATIONS_VALIDATION.md`; current limitations are in `README_RUST.md` and `RUST_FEATURE_MATRIX.md`.

### Closed cursor — P3.2a user requested-model filter

Added exact `model` filtering to the authenticated usage list. Both the filter and returned model use Go's requested-model expression, falling back to `model` when `requested_model` is blank; SQL keeps the authenticated owner predicate in both count and rows. Evidence: the real-PostgreSQL test first failed with the expected `400` (model key unsupported), then passed for mapped-vs-requested model, blank-requested-model fallback, foreign-user isolation and unsupported `group_id` behavior at that cursor. Full checks passed; see `RUST_FOUNDATIONS_VALIDATION.md`.

### Closed cursor — P3.2b API-key usage filter

Added Go-compatible signed integer parsing, active-key lookup, `400` for malformed IDs, `404` for missing/deleted keys, and `403` for foreign-owned keys. The key-owner check and filtered count/items share the same read-only Repeatable Read transaction; authenticated user scope remains mandatory. Real-PostgreSQL HTTP assertions cover own key, foreign key, nonexistent key, invalid ID and intersection with model filtering. Full checks passed; see `RUST_FOUNDATIONS_VALIDATION.md`.

### Closed cursor — P3.2c group usage filter

`group_id` filters the historical usage row’s group. Positive IDs restrict the count and page, nonpositive IDs leave the group unrestricted, and malformed values return `400`. A PostgreSQL HTTP test verifies exact totals in a shared group, intersection with API key and model, and missing and invalid IDs. The complete panel PostgreSQL suite passed 18/18.

### Closed cursor — P3.2d request type, stream, compaction and billing filters

Added `request_type`, `stream`, `native_compaction_v2`, `billing_type`, and `billing_mode` filters to both the count and page queries. `request_type` takes precedence over `stream`; historical request types and missing billing modes use the corresponding Go fallbacks. Real PostgreSQL HTTP tests verify rows, exact totals, owner isolation, filter intersections, and invalid input; the panel suite passed 19/19.

### Closed cursor — P3.2e dates, timezone and Go-compatible sort rules

Added strict `YYYY-MM-DD` parsing, half-open local-calendar date ranges, and IANA timezone conversion using PostgreSQL's timezone catalog. Missing or invalid per-request timezones fall back to Go's default `Asia/Shanghai`; arbitrary configured server-timezone parity is not included yet. `sort_by` supports `created_at` and `model`, falls back to `id`; invalid `sort_order` falls back to `desc`, with Go-compatible ID tie-breaking. Real PostgreSQL HTTP tests cover date edges, an America/New_York DST day, invalid timezone/date input, and sort fallbacks. Full panel PostgreSQL suite passed 20/20.

### Closed slice — P3.3a flattened regular-user usage DTO

Added the Go regular-user flat usage fields, including request-type/legacy flag normalization, request-ID null-to-empty behavior, nullable versus `omitempty` fields, image/cache metadata, user-visible IP/session metadata and requested reasoning-effort fallback. Upstream/account-pricing/admin fields remain absent. PostgreSQL HTTP regression covers scalar values, null/omission semantics, explicit and legacy request types, and sensitive-field absence; the serial panel suite passed 21/21.

### Closed slice — P3.3b1 embedded authenticated-user relation

`GET /api/v1/usage` now includes the shallow regular-user DTO relation, sourced from the already authenticated owner identity. It exposes only Go's public user fields (including notification settings and allowed groups), retains null/omitempty and timestamp behavior, and excludes password, notes, TOTP, and admin-only permission controls. A PostgreSQL HTTP RED asserted the missing relation; GREEN validates exact values and sensitive-field absence.

### Closed slice — P3.3b2 usage list relations and response-model gate

The list returns owned API key and subscription relations and localizes the historical usage group with `Accept-Language`. Deleted relations are omitted. Channel configuration is read in the same database snapshot. A boolean `features_config.expose_response_model` enables the final model when it differs from the displayed request model. The serial panel PostgreSQL suite passed 23/23.

### Closed slice — P3.4 usage detail and ownership

`GET /api/v1/usage/:id` follows Go's 400, 404 and 403 responses for malformed, missing and foreign records. A read-only snapshot checks the owner before reading the record and its channel configuration. The detail reuses the scalar and response-model projection with Go's detail DTO shape. The serial panel PostgreSQL suite passed 24/24.

### Closed slice — P3.5 user usage statistics

`GET /api/v1/usage/stats` shares the list's owner and request filters and adds Go's date and period defaults. It returns request, token, cost, duration and inbound endpoint totals. The serial panel suite passed 25/25. The Rust endpoint bounds the response to 1000 distinct inbound endpoints and 1 MiB of JSON.

### Closed slice — P3.6a usage dashboard trend

`GET /api/v1/usage/dashboard/trend` shares statistics filters and date bounds in a read-only snapshot. It uses the Go default server timezone for hour, day, ISO week and month buckets, and the requested timezone for range labels. The serial panel suite passed 26/26.

### Closed slice — P3.6b usage dashboard models

`GET /api/v1/usage/dashboard/models` groups by the requested model, falls back to the stored model for legacy rows, and orders the totals by token count. It reuses the user scope and date window of usage statistics and returns user costs. The serial panel suite passed 27/27.

### Closed slice — P3.6c dashboard snapshot

`GET /api/v1/usage/dashboard/snapshot-v2` bundles trends, requested-model totals and optional historical group totals in one read-only snapshot. Enabled sections share the same authorization, filters and date range. The serial panel suite passed 28/28.

### Closed slice — P3.6d dashboard API key usage

`POST /api/v1/usage/dashboard/api-keys-usage` returns actual costs for today and the preceding 30 days for up to 100 submitted key IDs. It returns zero costs for valid idle keys. The read scopes both the key and its usage records to the signed-in user. The serial panel suite passed 29/29.

### Closed slice — P3.6e dashboard overview

`GET /api/v1/usage/dashboard/stats` reports live key counts, all-time and current-day totals, and five-minute RPM and TPM. The effective platform breakdown uses the recorded group and falls back to the account for composite groups. The serial panel suite passed 30/30.

### Closed slice — P3.7a user error detail

`GET /api/v1/usage/errors/{id}` requires the exact stored setting `allow_user_view_error_requests=true`. The detail query scopes by authenticated user and projects only the user-facing fields, including the stored error body. Foreign and missing records share the same 404 envelope.

### Closed slice — P3.7b user error list

`GET /api/v1/usage/errors` uses the detail endpoint's visibility gate and field allowlist. It provides owner-scoped pagination, local date bounds, literal case-insensitive model matching, category and status filters, and stable sorting. The serial panel suite passed 32/32.

### Closed slice — P3.8 daily API key usage

`GET /api/v1/user/api-keys/{id}/usage/daily` validates the original 1–90 day range and checks live-key ownership in the same read-only transaction as the aggregate. The requested timezone sets the calendar window and its labels, and the server timezone sets the usage buckets. The serial panel suite passed 33/33.

### Closed slice — P3.9 configurable usage timezone

The top-level `timezone` setting, defaulting to `Asia/Shanghai`, drives usage date fallback, dashboard buckets and cost windows. A PostgreSQL HTTP fixture with `Pacific/Honolulu` verified the fallback, the separate requested-timezone trend window, and the timezone and offset in public settings.

### Closed slice — P3.10 authenticated panel rate limits

Mounted authenticated routes use a per-user 60-second global budget. Usage routes and daily key usage also consume the heavy budget. The loopback runtime uses bounded process-local counters, reads the stored settings, and honors the configured administrator exemption. HTTP regressions cover the shared heavy budget, user isolation and `Retry-After`.

### Closed slice — P3.11 self-service profile writes

`PUT /api/v1/user` updates the authenticated user's supplied fields and returns the existing profile projection. The transaction covers the user row, avatar, email identity backfill and successful audit. PostgreSQL regressions cover field preservation, clearing a threshold and avatar, inline compression and rollback on an email-identity ownership conflict.

### Closed slice — P3.12 self-service password change

`PUT /api/v1/user/password` verifies the current bcrypt hash and conditionally updates that hash in PostgreSQL. The new hash invalidates previously issued access and refresh tokens through the existing version checks. Concurrent requests with the same initial hash allow one write. A sanitized success audit and email identity backfill commit with the replacement.

### Closed slice — P3.13 user platform quota reads

`GET /api/v1/user/platform-quotas` reads active rows for the authenticated user. The response preserves nullable limits and calculates daily and weekly resets in the configured server timezone and monthly resets after 720 hours. Expired windows return zero usage and null reset timestamps while the PostgreSQL rows retain their stored values.

### Closed slice — P3.14 TOTP status and verification method

The authenticated TOTP reads return the stored enrollment, optional Unix timestamp, global feature flag and the verification method selected by the email-verification setting and the user's stored role. Administrators use password verification.

### Closed slice — P3.15 password login with TOTP

Password login issues a five-minute challenge, and `POST /api/v1/auth/login/2fa` verifies a six-digit TOTP code using the existing Go AES-256-GCM ciphertext. Tests cover single-use completion, expiry and per-user attempts. Challenge state is process-local. The fork branch was verified at `86f3da398a62510a5d9b57057aa5a8177b1abf0c`. Enrollment and OAuth binding are separate work.

### Closed slice — P3.16 successful login activity

Completed password and TOTP authentication record the Go login timestamps and backfill the canonical email identity. Pending challenges, wrong codes and token refreshes leave login activity alone. Backfill preserves existing identity ownership. Provider first-bind grants remain a separate flow.

### Closed slice — P3.17 TOTP enrollment

The password path creates a five-minute enrollment session bound to the user and credential version. Confirmation consumes a setup after a valid dynamic code and commits the Go-compatible encrypted secret, enabled timestamp and sanitized audit in one transaction. The email-code path depends on the email workflow.

### Closed slice — P3.18 TOTP disable

Password-verified disable clears the enrollment and records one sanitized success audit in the same transaction. The write checks the authenticated credentials and enrollment snapshot. The status read reports the cleared enrollment, and password-only login resumes.

### Closed slice — P3.19 TOTP step-up for legacy administrator key revocation

TOTP verification grants 15 minutes of elevated access to the current session. The legacy administrator key revocation is the first protected operation. It checks the stored administrator role, the current compliance acknowledgement and the step-up setting. Email verification and the remaining administrator operations are tracked separately.

### Closed slice — P3.20 verification email for TOTP

A local SMTP fixture verifies account-bound email codes for TOTP setup and disable, including delivery, cooldown and one-time consumption. The administrator password rule still applies. Delivery uses a numeric loopback SMTP address and waits for local acceptance. Shared code state, TLS, SMTP authentication, localization and the Go mail queue remain open compatibility work.

### Closed slice — P3.21a registration request gates

The PostgreSQL-backed register route checks backend mode, request format, local admission, CAPTCHA settings, registration enablement, reserved addresses and required verification fields.

### Closed slice — P3.21b password account creation

Password registration creates an active user and sets the balance, concurrency, RPM and login timestamps in the existing schema. It rechecks settings in the insertion statement, uses the Go transaction lock keys to serialize inbox aliases, and returns the access and refresh token pair. The supported path covers installations without invite or email requirements or supplemental signup grants.

### Closed slice — P3.21c public verification email

`POST /api/v1/auth/send-verify-code` checks registration access, peer admission and the address policy, then returns the countdown after loopback SMTP accepts delivery. Email-required registration consumes the process-local code once. The code is bound to the case-normalized recipient and expires after 15 minutes.

### Closed slice — P3.21d invitation validation and redemption

`POST /api/v1/auth/validate-invitation-code` reports the Go type/status result without reserving the code. Registration checks expiry before consuming an email code and conditionally updates the same invitation record in the user-creation transaction. If another writer wins, the losing account is rolled back. Preflight rate limits are process-local.

### Closed slice — P3.21e registration domain quotas

When a non-empty suffix allowlist and the quota switch are enabled, addresses outside the list share one live account per registrable domain. Email delivery and registration use the same checks. Account creation rechecks live users after taking the Go-compatible domain lock and before claiming an invitation. The pinned suffix rules and their Unicode behavior have been checked against `golang.org/x/net v0.62.0`.

### Closed slice — P3.21f signup platform quotas

Password signup snapshots configured limits for the 14 concrete platforms after account creation. Email grants override each non-null field independently, including zero. A malformed layer leaves the other layer intact. A failed batch leaves the account and invitation committed and may leave the user without platform limits. Tests read back the result through `GET /api/v1/user/platform-quotas`.

### Closed slice — P3.21g default subscriptions

After account creation, Rust applies the selected subscription list before platform quotas. The tests check calendar-day renewals across DST, the expiry cap, list replacement and fallback, group visibility, statement rollback and a batch deadline with one connection. A failed or interrupted batch can leave partial grants. Redis invalidation remains pending.

### Closed slice — P3.21h registration promo codes

Public promo validation checks the switch before the request body. Password signup applies a promo after the account and invitation commit. PostgreSQL serializes competing claims on the last use. The tests verify the returned balance, cumulative recharge, usage history, expiry during a lock wait and rollback of a failed credit. Distributed rate limits and cache invalidation remain pending.

### Closed slice — P3.21i signup affiliate profiles and inviter binding

After subscription and quota defaults, a password signup initializes its own affiliate profile even if referrals are off. The optional binding only fills a missing inviter. A counter error rolls back the binding, preserves the profile and allows the subsequent promo credit. No referral money moves at signup.

### Closed slice — P3.22a email first-bind defaults at login

An existing email identity with source `auth_service_dual_write` can receive an unclaimed first-bind grant at completed login. Login backfill, another owner's identity and pending TOTP do not qualify. The unique claim, additive balance and concurrency, and every subscription commit together. A failed grant leaves login activity intact. This does not implement new identity binding.

### Closed slice — P3.22b authenticated email binding codes

`POST /api/v1/user/account-bindings/email/send-code` authenticates the user before parsing the body. It checks the strict address policy and live account ownership before sending a loopback email. Aliases are folded for conflict detection, not for delivery or cooldown. Codes share the process-local registration mailbox store. Sending does not reserve or replace an address.

### Closed slice — P3.22c authenticated email binding and replacement

A delivered mailbox code is consumed before rechecking address policy and password. The write uses the signup inbox locks and rechecks current credentials. The user, owned email identity, applicable first-bind grant and sanitized audit commit together. A successful bind clears local refresh sessions, and rehashing changes the access-token fingerprint even on a same-address bind. The returned profile is not a new token pair. Codes and session cleanup remain local.

### Closed slice — P3.22d third-party identity removal

`DELETE /api/v1/user/account-bindings/{provider}` now shares its last-login-method policy with the profile projection. An owner lock serializes concurrent removals. Identity cleanup and MCP grant revocation commit together. Only actual removal clears the user's process-local refresh sessions, including those waiting for database checks. No new credential fingerprint is generated: this does not immediately invalidate an existing access JWT.

### Closed slice — P3.22e user-initiated session revocation

`POST /api/v1/auth/revoke-all-sessions` uses the authenticated subject, not a payload user ID. It clears local refresh sessions before updating MCP grants. A grant failure is visible and retryable but cannot restore the refreshes. It does not rewrite the user row, alter sign-in methods or change the credential fingerprint. Other processes do not share the local refresh state.

### Closed slice — P3.22f access-token binding mismatch

When binding is enabled, a changed peer or normalized User-Agent on a bound JWT rejects the request before backend mode and rate limiting. Only that local refresh family is revoked, including successors of the original login. A best-effort PostgreSQL audit uses the matched route, never a raw URI. A blocked audit cannot permit access or undo revocation. Direct socket peers only; shared revocation and trusted proxy processing are not covered.

### Closed slice — P3.22g third-party binding URL preparation

`POST /api/v1/user/auth-identities/bind/start` returns a local browser GET URL for four providers. The profile uses the same builder. It does not set a cookie, start a provider request, create pending state or bind an identity. The route returns a URL even when an identity already exists. The current Vue client builds its own URL and uses the separate cookie endpoint below.

### Closed slice — P3.22h OAuth binding cookie lifecycle

`POST /api/v1/auth/oauth/bind-token` hands a verified access JWT to the browser via a scoped ten-minute HttpOnly cookie and an empty 204. Logout expires that cookie regardless of the incoming path and still revokes the submitted local refresh if other OAuth state is unsupported. No provider GET, callback, account binding or full browser acceptance yet.

### Closed slice — P3.22i pending OAuth logout

The existing logout route emits all 23 deletions at their Go paths. A matching browser/session pair can consume a live PostgreSQL row exactly once and remove the stored completion credentials without returning them. Local refresh revocation precedes the best-effort pending write. Browser deletion alone does not prove database consumption. DingTalk, email OAuth and promo state outside the Go cleanup list still report 501 when supplied.

### Closed slice — P3.22j LinuxDo binding start

The LinuxDo binding GET revalidates the browser handoff against the active user and current credential version. It generates the authorization URL, state, browser key, signed binding context and optional PKCE challenge. No provider request or database write occurs. The tested redirect is not a completed binding. The Go-compatible default provider URL is fixed; custom authorization endpoints must be numeric loopback mocks.

### Closed slice — P3.22k LinuxDo callback validation

The binding start now feeds the callback in local HTTP tests. A provider error or incomplete request redirects to the Vue error fragment before cleanup. Once both parameters are present, the callback checks the state, browser key format, optional PKCE verifier syntax, intent and signed binding target. It attaches six cookie deletions before sending the response. A valid envelope still returns 501, not a successful grant, login or account link.

### Closed slice — P3.22l bounded LinuxDo token exchange (local mock only)

Default callbacks still make no request. An explicit local mock can exercise the authorization-code POST, optional PKCE and three client authentication methods with reserved fixtures. The application shares a no-proxy, no-redirect client with two slots, a total deadline and a bounded response. In token-only mode the mock access token is dropped before userinfo; no pending state or account is created. Real authorization codes and existing installation credentials are not supported by this simulation.

### Closed slice — P3.22m LinuxDo mock userinfo and subject mapping

An explicit second opt-in permits a same-origin GET after token exchange. Both operations share a single deadline and permit. Default Go subject and profile paths map to an allowlist of claims; only the provider subject supplies the synthetic address. Tests verify that two different subjects with the same provider email remain distinct. No mock identity is authenticated for a real installation. With ordinary runtime JSON, claims are dropped at the pending-session boundary.

### Closed slice — P3.22n isolated LinuxDo pending-session creation

Only the in-process Rust fixture can opt into this write. The store confirms the disposable database and active synthetic target inside the transaction, locks that target and checks for a prior session on the same browser key. Only a confirmed commit issues the Go-shaped cookie. The tests cover lock failure, collision rollback, concurrent requests, logout and replay of the retained pair. No permanent identity, login, entitlement or adoption decision is created. This is not end-to-end replay protection or a production OAuth callback.

### Closed slice — P3.22o pending exchange validation

The new POST route validates optional decisions, cookies and session state without loading credentials or writing to PostgreSQL. It distinguishes consumed, expired, mismatched and malformed sessions. At this checkpoint all valid completion objects stopped at 501 with no cookie changes. The isolated callback-to-exchange test confirms that even an explicit decision does not yet mutate the account. 53/743 baseline patterns mounted; three focused matches and 50 partial.

### Closed slice — P3.22p read-only LinuxDo profile suggestion

Before any decision is supplied, a matching, active LinuxDo binding session with a safe suggestion now returns the Vue adoption prompt. The callback fixture exercises this branch through the HTTP router. At this checkpoint an explicit boolean, even false, stopped at 501. No new session, identity, adoption decision or entitlement. 53/743 mounted, no new route.

### Closed slice — P3.22q isolated binding completion and ownership checks

Two explicit false values confirm a LinuxDo binding without changing the profile. Only a live receipt retained by the issuing mock can enable this on the disposable database. The transaction locks the original target and pending session, rejects foreign ownership and row changes, updates the decision link, applies the provider grant once and consumes the session. It cannot log in. The ten new regression cases include competing consumers, grant rollback, replay, rebind and the 64-receipt limit. Ordinary JSON and other app instances cannot enable the write. Still 53/743 patterns mounted.

### Closed slice — P3.22r isolated display name adoption

The issuing mock now accepts `adopt_display_name=true, adopt_avatar=false` as well as two false values. The same transaction re-reads the bounded suggestion from the locked session, trims it, keeps the first 100 Unicode scalars and updates the username and identity display name. It preserves the original suggestion and avatar. Seven new tests cover profile readback, metadata limits, ownership, retry, concurrent decisions and rollback. No new route or production write path (53/743 mounted).

### Closed slice — P3.22s isolated avatar adoption

The original mock accepts all four explicit name/avatar choices for eligible suggestions. The prompt and locked session use the same LinuxDo URL policy. The normal profile and binding paths share the `remote_url` record constructor and database upsert. The binding transaction writes the avatar after the first-bind grant, without fetching a picture. Eight focused cases cover profile readback, failed writes, races and the stricter missing/unsafe avatar rule. This closes the synthetic profile selection cases, not live provider binding. No route added (53/743).

### Closed slice — P3.23a LinuxDo login start (GET and POST)

`/api/v1/auth/oauth/linuxdo/start` now issues an authorization redirect on GET and the Vue JSON envelope on POST. Both reuse the binding cookies, state, return path and optional PKCE logic but clear stale targets for login. Explicit binding intent requires the same verified handoff. Backend mode precedes the process-local POST budget. Turnstile alone does not gate this flow; Tencent and Aliyun are unsupported and fail closed. Ten new tests include a login start through the current callback boundary (501, no account or token). Now 55/743 baseline patterns mounted, three focused matches and 52 partial.

### Closed slice — P3.23b LinuxDo login callback for an existing identity (isolated fixture)

With the in-process fixture, an explicit login can now reach the loopback token and userinfo endpoints. The store finds an existing active synthetic owner by the complete provider key, locks the user, then locks and rechecks the identity. A login handoff records the local address, preserves the separate upstream claims and returns the pending cookie only after commit. Its receipt cannot authorize a binding. Tests cover concurrent callbacks, unbinding while waiting, changed ownership, browser checks and logout. No signup, grant or token issuance. Ordinary JSON still returns 501 before login exchange. No router changes: 55/743 mounted, three focused matches and 52 partial.

### Closed slice — P3.23c Existing LinuxDo login: eligibility and denials (isolated fixture)

The issuing mock dispatches by its live receipt before considering profile choices. A single read-only snapshot checks pending state and both deadlines, the browser, the current user and backend-mode policy, and the original session, user and identity versions. Login completion uses exact `active` and `admin`, unlike callback status normalization. The check returns only a status. No adoption prompt, decisions, consumption or login token. A valid check still returns 501 with the pending cookies intact. The protected router has not changed: 55/743 mounted, three focused matches and 52 partial.

### Closed slice — P3.23d Existing-owner LinuxDo default completion (isolated fixture)

A second programmatic-only switch enables completion for an existing synthetic owner with no profile decision and no user TOTP. The receipt selects login, not binding. The write rechecks the session, owner, provider identity and settings under lock. A reserved refresh entry counts against the normal limits and cannot rotate. The metadata merge, false/false decision and consumption commit together without a LinuxDo first-bind grant. Only a confirmed commit can release a usable pair. Standalone preflight and ordinary JSON retain their prior behavior. No additional routes (55/743 mounted, 3 focused matches, 52 partial).

### Closed slice — P3.23e Existing-owner LinuxDo login choices (isolated fixture)

The same login transaction now accepts either or both profile flags, including an explicit decline. On a fresh login decision, omitted/null flags default to false. The binding flow still requires two explicit flags. Both paths select only locked suggestions. A failed avatar write rolls back the name, metadata, decision and consumption. Login never grants LinuxDo first-bind defaults. No new switches or routes: 55/743 mounted, 3 focused matches and 52 partial.

### Closed slice — P3.23f Unlinked LinuxDo account choice (isolated fixture)

The pending fixture can return two read-only Vue steps for an unlinked subject. A unique eligible compatibility match suggests an account; verification or forced email with no match requests creation. Ambiguous matches stop at the callback. Choice receipts cannot authorize login or binding, even when a target exists and both adoption flags are submitted. A browser-scoped transaction lock covers duplicate login callbacks without a user to lock. No route count change: 55/743 mounted, 3 focused matches and 52 partial.

### Closed slice — P3.23g Pending verification: existing synthetic mailbox

`POST /api/v1/auth/oauth/pending/send-verify-code` checks rate, JSON, CAPTCHA settings, browser and registration context. Only the issuing LinuxDo fixture can select an existing account. A locked transition preserves the original deadline and publishes a new choice-only receipt after commit. This returns Go's top-level pending status, not a countdown or proof. The following exchange uses the normal envelope and checks the selected account version. 56/743 patterns mounted (3 focused matches, 53 partial, 687 unregistered).

### Closed slice — P3.23h Pending verification: local delivery to a new synthetic mailbox

The issuing fixture can now deliver a verification code for an unclaimed `@example.invalid` address to its explicitly pinned loopback listener. Existing accounts still return a raw choice. For a new address, SMTP acceptance returns the success envelope and a 60-second countdown. This does not reserve the address, grant ownership, consume the session or enable email in runtime JSON. The router is unchanged (56/743 patterns, 3 focused matches, 53 partial).

### Closed slice — P3.23i Pending account creation: admission and existing-account choice

`POST /api/v1/auth/oauth/pending/create-account` validates bounded input, then checks the browser and session. It shares the locked existing-account transition with send-code. A choice is not authentication. Only new synthetic mailboxes reach the backend-mode and CAPTCHA checks; actual creation remains unsupported. If CAPTCHA is enabled during an existing-account send-code lock wait, the browser keeps its valid session. Coverage: 57/743 mounted, 3 focused matches, 54 partial, 686 unregistered.

### Closed slice — P3.23j Pending creation: registration policy and mailbox proof lifecycle

With the LinuxDo mail fixture pinned, creation requires open registration and exact-mailbox proof even if only forced third-party email is enabled. Failed attempts are shared across consumers. A valid code can have only one holder. Cancellation and the current 501 release it without resetting its age or failures; normal mailbox consumers still spend it once. No account, pending-session proof or token is written. Router coverage remains 57/743 (3 focused matches, 54 partial, 686 unregistered).

### Closed slice — P3.23k Pending creation: invitation and address eligibility

The pinned LinuxDo fixture validates invitations only after proof. A duplicate inbox triggers an exact normalized lookup, not an alias-based account suggestion. The tests cover policy changes since delivery, the owner changing during invitation lookup and cancellation while waiting. Neither a rejected request nor the final 501 spends either code. Coverage stays 57/743 (3 focused matches, 54 partial, 686 unregistered).

### Closed slice — P3.23l.1 Shared registration transaction step

`CheckedAccount` keeps the bounded input and domain validation ahead of admission. `stage_account` applies the same advisory locks, duplicate checks, user insert and conditional invitation claim inside the caller's READ COMMITTED transaction. It returns an uncommitted user ID, not a token. The password path rolls back on error and rechecks the expected settings after a claim wait. Store tests exercise identity uniqueness failure, stale invitation, explicit rejection, cancellation and visibility from a second connection. This step still inserts the email source, not a LinuxDo signup. There is no pending HTTP creation yet. Coverage stays 57/743 (3 focused matches, 54 partial, 686 unregistered).

### Closed slice — P3.23l.2 Locked pending creation receipt

`PreparedSession` separates the validated fixture input from issuance on a caller-owned transaction. `CreationRequest::lock` validates the original unlinked receipt, browser, row version, policy stamp, ownership and projection under the session lock. The pending endpoint repeats this check after successful invitation and address preflight, then rechecks backend mode, CAPTCHA and registration before 501. The issuer, locked receipt, staged email account and once-only session consumption ran together in a rollback-only store test. This is not an HTTP account creation or provider binding. Coverage remains 57/743 (3 focused matches, 54 partial, 686 unregistered).

### Closed slice — P3.23l.3 LinuxDo signup staging in rollback-only tests

`profile/linuxdo_signup.rs` composes locked receipt, provider balance and concurrency, invitation claim, insert-only provider identity and independent name/avatar adoption. The ID comes from the staged mailbox user, never the browser. Signup does not award first-bind credit or mark a successful login. The new constructor, composition and identity insert are **test-build only** until the proof and commit protocol is ready. Ordinary registration still uses the email source. The pending HTTP path still stops at 501 after successful preflight. No change to the 57/743 mounted patterns (3 focused matches, 54 partial, 686 unregistered).

### Closed slice — P3.23l.4 Atomic fixture store completion

`LocalStore::complete_linuxdo_fixture_signup` is now built outside `cfg(test)` for the opted-in disposable fixture only. It stages the account, invitation, insert-only identity and adoption, verifies the owner satisfies the existing fixture login restrictions, prepares private state, rechecks settings under row locks, consumes the pending session and checks readiness before commit. No committed result is returned on rollback, cancellation or an unconfirmed commit. This supersedes the test-build-only restriction in P3.23l.3; it does not expose HTTP completion. The shared address rules in `registration/address.rs` also serve password, binding and pending preflights. No new routes (57/743, 3 focused matches, 54 partial, 686 unregistered).

### Closed slice — P3.23m.1 Server credentials at the transaction boundary

`auth_http/pending_signup.rs` exercises a preflighted synthetic signup with the real bounded bcrypt worker, mailbox cache, JWT signer and process-local refresh reservations. It is **compiled only for server library tests**, not called from the router. The parser retains zeroizing password/affiliate strings and independent adoption choices; the HTTP preflight drops these fields before its first database wait and still returns 501 on the new-account path. Existing fixture login and the test adapter share `reserve_pair`. No route count change (57/743, 3 focused, 54 partial).

Before COMMIT is possible, rejection or cancellation releases both holds without extending the original proof lifetime. In the last synchronous store callback, recheck the refresh reservation and irreversibly consume the exact live proof. There is no atomic transaction spanning process memory and PostgreSQL: if COMMIT fails or its acknowledgement is lost, require a new code, never retry the write, and never publish the pair. Only a confirmed commit permits refresh publication, which still checks for revocation under lock.

### Closed slice — P3.23m.2 LinuxDo subscriptions and platform quotas

The fixture store now carries the four additional LinuxDo/global settings through its last policy check. After a confirmed signup commit, it shares `apply_signup_defaults` with password signup, using LinuxDo keys rather than email overrides. A nonempty source subscription list replaces global terms. Configured platform fields patch global limits; null inherits and zero explicitly disables. No first-bind rewards are issued. The original permit covers both bounded stages, even in a one-connection pool. A subscription timeout need not prevent quota snapshotting. These optional writes are not atomic with the account: cancellation after commit may leave incomplete defaults, without a published credential or automatic replay. The server adapter stays test-only; no new routes (57/743, 3 focused, 54 partial).

### Closed slice — P3.23m.3 Affiliate, promo and successful login

The store shares post-commit affiliate initialization, gated referral binding and numeric promo credit with password signup. Referral input comes from the form. LinuxDo promo credit comes only from the bounded string on the locked original pending row. The test-only server adapter records successful login and backfills the mailbox identity before publishing the prepared pair. After a committed signup, cancellation during a reward wait can leave a registered user and earlier rewards without later rewards or a published pair. There is no automatic retry. Ordinary HTTP signup remains preflight-only (57/743 mounted patterns).

### Closed slice — P3.23n Synthetic HTTP creation

The isolated `create-account` router can now carry a captured proof through signup, return the Go token payload and clear the pending cookies. `local_signup_fixture` is off by default and unavailable in JSON. It requires the existing mock, pending, login, capture and disposable database gates. The address must match the exact synthetic panel format before hashing. Existing account suggestions are not logins. A confirmed policy rollback can report registration closure without spending proof. The route is still partial (57/743 mounted: 3 focused, 54 partial). No live signup or browser acceptance.

### Closed slice — P3.23o.1 Bind-login request and browser preflight

`POST /api/v1/auth/oauth/pending/bind-login` now validates input before cookies, then checks only browser session state. A matching session with or without a target stops at 501, preserving the browser and any prior account suggestion. The handler drops password input before database work and issues no credentials. The route delta is exactly one: 58/743 mounted (3 focused, 55 partial, 685 unregistered). This is not password or provider authentication.

### Closed slice — P3.23o.2 Existing-account credential checks

An independent, JSON-inaccessible `local_bind_login_fixture` requires the local login fixture. Only the issuing LinuxDo mock with an unlinked, current, browser-matched choice can check a synthetic panel account. No stored credentials leave the server. Status precedes the password worker; target conflict precedes backend mode. Password work holds no PostgreSQL connection. Recheck the choice after verification and the user on a match. Passing these read-only checks still returns 501, including for admins and TOTP accounts. The baseline route count remains 58/743.

### Closed slice — P3.23o.3 Bind-login transaction guards

After fixture password verification, the choice guard locks pending first (same receipt and order as account selection), then the active user and ordered login settings. It compares the verified credential, role and enrollment and rechecks the unlinked choice and normalized email after the last wait. The dry run never returns an authorization to another transaction. Both checked and second-factor branches remain 501. No added route (58/743), no provider calls or binding writes.

### Closed slice — P3.23o.4 Stage bind-login identity and adoption

Only the existing in-process bind-login fixture rehearses the mutation. Fresh decisions default each absent or null field to false. The protected choice supplies both suggestions; signup and existing owners now share an insert-only identity path with separate eligibility predicates. The existing-owner preview rolls back all staged data on success or failure. It cannot transfer a provider identity, commit profile changes, consume a pending session or authenticate the browser. PostgreSQL sequences can advance. No new route (58/743 mounted).

### Closed slice — P3.23o.5 First-bind grants and final checks

The isolated bind-login rehearsal now applies the existing additive LinuxDo first-bind plan after the identity and decision and before the avatar. Disabled or previously claimed plans do nothing. Missing subscription groups abort the entire transaction. Recheck the original grant settings after waits, then verify the decision still links the exact subject to the active user, the pending receipt and deadline are current and the email is unambiguous. Success is still rolled back and returns 501. No change to the 58/743 mounted patterns.

### Closed slice — P3.23o.6 Atomic store completion and reservation

`complete_linuxdo_fixture_bind_login` reuses the locked staging path in the isolated database. It prepares private, reversible state against the edited account and locked binding flag. After obtaining the pending write lock it rechecks grants, receipt, choice and ownership. It consumes the pending row, tests readiness and returns the reservation only after confirmed commit. The HTTP route still invokes the rollback-only preview. No new route (58/743 mounted).

### Current integration

M2 combines identity and self-service behavior under one acceptance pass. The focused identity set passed 124 tests; the full panel PostgreSQL suite passed 388 tests, the store all-targets test command completed successfully, and final `cargo fmt --all --check` plus Clippy with `-D warnings` passed. Custom-key and active-subscription-group behavior now has local PostgreSQL coverage; OAuth chooser/nonterminal status projection, passkey defaults/action CAPTCHA policy and shared public-IP limits are covered. Real provider exchange, distributed key cache, live mail/CAPTCHA verification, usage settlement and the other explicitly listed 501 paths remain outside this module's local acceptance. No live services, new production credentials or production data are used.

## Delivery gates

### G0 — repository and reproducibility

- [x] Official fork, fixed compatibility baseline and isolated development branch.
- [x] Install local Rust/Git tools without changing global PATH.
- [x] Record manifests, lockfile, build and unit-test commands in CI (Windows 2025 and Ubuntu 24.04 checks verified in run 48483308857).
- [x] Produce route/config/schema compatibility inventory from pinned sources; current Rust route delta and known configuration/data gaps are recorded in `RUST_FEATURE_MATRIX.md`, `RUST_DATA_COMPATIBILITY.md`, and `RUST_FOUNDATIONS_VALIDATION.md`.

### G1 — bounded first request path

- [x] Resource reservation has zero/overflow/concurrency/cancellation tests (13 unit tests and a non-Clone compile-fail doctest passed locally).
- [x] Incremental SSE handles chunk boundaries, CRLF, multiline data and oversized events (protocol 18 unit tests plus documentation test).
- [x] Config rejects insecure URLs, invalid auth settings and impossible limits.
- [x] Development-key authentication and admission precede upstream contact in explicit local_mock mode; DB auth remains G2.
- [x] Local-mock JSON/SSE preserve raw bytes and cancelled clients release capacity; yielded HTTP byte frames retain leases until actually freed.
- [ ] Timeouts, overload and unsupported capabilities fail explicitly.
- [ ] A full path includes safe usage persistence/reconciliation, not only forwarding.

### G2 — compatible data and business logic

- [ ] Original API-key lookup, ACLs, expiry/revocation and user/group/subscription constraints.
- [ ] Shared database migration history/checksums and advisory-lock behavior.
- [ ] Transactional/idempotent usage billing and exact decimal calculations.
- [ ] Provider account selection, concurrency accounting and failover without duplicate charge/replay.
- [ ] OAuth refresh single-flight/locking, refresh-token rotation and encrypted secret compatibility.
- [ ] JWT/password/TOTP/session validation and management APIs.

### G3 — provider and management parity

- [ ] OpenAI Chat Completions, Responses HTTP and WebSocket behavior.
- [ ] Anthropic Messages, count_tokens and streaming/tool events.
- [ ] Gemini/other baseline provider capabilities, images/audio and documented endpoint matrix.
- [ ] User/admin/subscription/payment/monitoring/audit/backup behavior.
- [ ] Plugin-host gRPC/versioning/lifecycle compatibility, or clearly disclosed unsupported plugin capability in pre-releases.
- [ ] Existing frontend can complete important flows against Rust without a Go process.

### G4 — local acceptance and pre-release

- [ ] Local functional integration suite against deterministic mock upstreams (no paid calls by default).
- [ ] Test only disposable/de-identified databases; restore and rollback rehearsal.
- [ ] Cold start, stable idle, parallel streams, slow consumer, repeated disconnect, large request, long WS history, sustained load and recovery after load.
- [ ] Measure process-private/working-set and whole-stack memory separately; record platform, versions, configuration, dataset, sample interval and workload.
- [ ] Compare baseline Go, tuned Go, Rust and New API only where functionality/load/storage match.
- [ ] Release build, checksums, versioned configuration, limitations, test instructions and security disclosure contact.
- [ ] Tag `rust-v...` and mark GitHub Release **pre-release**; do not trigger the legacy Go release workflow with a misleading `v...` tag.

## Migration safeguards

- Keep migration filenames and checksums intact; do not feed the original migration table into an unrelated default migrator.
- The original PostgreSQL migration runner handles non-transactional migrations and historical checksum exceptions. This behavior needs dedicated compatibility tests.
- Route a live request to one implementation only. Do not shadow-send billable requests or run two independent settlement loops against the same account.
- Restore database snapshots as well as application versions when a rollback requires it; an old image alone is not a data rollback.
- Do not leak inbound API keys to providers or return upstream credentials/URLs in errors.
- Unsupported features must have explicit errors and must remain marked unsupported in release notes.

## Local environment discovered

The local host is Windows. A portable Rust MSVC toolchain and existing Visual Studio Build Tools can build native tests. Git and GitHub CLI authentication are now available. Go is available as a workspace-local executable. A working local Docker/WSL Linux runtime has **not** been established. No Linux or whole-stack benchmark has been run yet. Setting up a non-disruptive local test stack is a separate tracked requirement, not a reason to claim a benchmark passed.

## Current verification

Latest local Windows checkpoint (P3.1): default workspace tests, all 17 opted-in panel PostgreSQL HTTP tests, formatting, strict Clippy and the server Release build passed. See `RUST_FOUNDATIONS_VALIDATION.md` for the exact commands and boundaries and `RUST_DB_VALIDATION.md` for earlier PostgreSQL migration/settlement evidence. Loopback-only relay, full connection/slow-peer protection, usage-write integration and production parity remain separate gates. None of these tests is a whole-stack resource measurement.
