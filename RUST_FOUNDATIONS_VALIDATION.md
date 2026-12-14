# Rust foundations integration checkpoint — 2026-12-11

This is an **experimental component checkpoint**, not the requested complete
backend replacement. The original Vue and Go sources remain unchanged relative
to v0.2.28 (`aa5d53fe81509314f371d53e3b3aa6495ac88b00`). The executable still
exposes health/readiness and a deliberately loopback-only mock relay. New
persistence and authentication libraries are not yet wired into business HTTP
routes. Endpoint coverage has not increased merely because libraries exist.

## Executed on the integrated code

Windows, cached Rust dependencies, pinned lockfile, portable PostgreSQL16.16.
No deployment, real-user data, payment or paid upstream request was used.

| Command / suite | Actual result |
| --- | --- |
| `cargo fmt --all --check` | passed after formatting the new review assertions |
| `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` | passed |
| `cargo test --workspace --all-targets --offline --locked` | **106 passed**,53 DB cases intentionally ignored |
| `cargo test --workspace --doc --offline --locked` | **2 passed** |
| panel `/api/v1/auth/me` + `/api/v1/user/profile` with real PostgreSQL, explicit opt-in, serial | **3 passed** |
| `cargo build --workspace --release --offline --locked` | passed |
| migrations / `local_postgres`, explicit opt-in, serial | **20 passed** |
| store / `local_postgres`, explicit opt-in, serial | **15 passed** |
| store / `identity_postgres`, explicit opt-in, serial | **8 passed** |
| store / `settings_postgres`, separate explicit opt-in, serial | **7 passed** |
| baseline `git diff --exit-code ... -- backend frontend` | passed |

The **50 real PostgreSQL tests** are separate execution evidence, not counted
among the103 ordinary assertions. DB commands use `--test <suite> --offline
--locked -- --ignored --test-threads=1`. `SUB2API_LOCAL_DB_TESTS=1` is required;
the settings suite additionally uses `SUB2API_SETTINGS_DB_TESTS=1`. Each suite
asserts its fixed disposable database and does not take a production URL.

The cluster was stopped across the intervening environment restart. The first
new checks therefore did not run DB tests. The exact authorized test cluster was
recovered, then restarted with its original numeric-loopback55432/32-connection/
64MiB settings; all50 tests above subsequently ran. No database files or stale
pid locks were manually deleted. This incidental PostgreSQL WAL recovery is
**not** a crash-at-every-boundary application recovery test.

## Added compatibility boundaries

- **Migrations:** all306 unchanged upstream SQL files embedded and executed by
  Rust; replay retains original hashes, synthetic IDs and exact balances. All17
  historical checksum sets, seven invalid-index repair mappings, Atlas public
  probes/ordering and normal/notx ledger atomicity have focused assertions.
  External cancellation uses bounded PostgreSQL CancelRequest, not an assumption
  that closing TCP cancels server execution. The3 independent review assertions
  for ledger-insert failure and validate-before-effects passed in the20-case run.
  See `rust/migrations/README.md` for actual behavioral RED/GREEN history and
  runtime-teardown/ambiguous-commit limitations.
- **Identity repository:** live versus soft-deleted users, inactive records,
  Go-normalized email ambiguity, exact persistent decimal values and nullable
  fields, allowed-group ordering, snapshot and resource/timeout boundaries.
  Password/TOTP material has redacted Debug and no public serialization. This is
  not the complete profile DTO: avatar and five-provider identity summaries must
  still be loaded and mapped. See `rust/store/IDENTITY_VALIDATION.md`.
- **Settings repository:** missing versus empty values, ID-preserving upserts,
  one timestamp per atomic batch, idempotent hard delete, SQL-gated output limits,
  shared pool/admission and cancellation. No business defaults, secret masking
  update protocol or public-settings serialization is implied. See
  `rust/store/SETTINGS_VALIDATION.md`.
- **JWT/password primitives:** HS256 issuance and HS256/384/512 validation with
  explicit clocks,8192-byte token/input/output checks, original optional claims,
  Go normalization/derived version/session-binding hash, redacted diagnostics.
  Independent Go HMAC/serialization goldens and41 exact Go x/crypto0.58 bcrypt
  vectors passed. Password generation is raw-byte `$2a$` cost10 with Go's72-byte
  boundary; blocking workers retain admission after caller cancellation. The
  entire auth library has **18 passing assertions** within the103 total. See
  `rust/auth/VALIDATION.md` and `rust/auth/PASSWORD_VALIDATION.md`.

## Explicit remaining gates

No durable refresh rotation/reuse revocation, Redis rate limiting, captcha, MFA/passkeys/OAuth, install/startup migration wiring, remote DB TLS policy, admin API, provider scheduling/conversion, media/payment/MCP/plugin/background-job parity, usage-log settlement recovery or unchanged-Vue end-to-end acceptance is claimed here. Database-backed login and selected authenticated profile/panel endpoints were added later; see the current delta in `RUST_FEATURE_MATRIX.md`. They do not close the full authentication/session gate. Large-field, group-cardinality, bcrypt-cost and legacy noncanonical parser refusals are documented resource policies, not proof of accepting every existing database. No whole-stack CPU/RSS/latency gain has been measured.

A separate PostgreSQL CI workflow was authored to run these ignored suites on a
fresh reference schema. Its existence alone is not a successful CI result; cite
a specific completed run and exact commit before claiming remote verification.
The complete feature/acceptance ledger remains `RUST_FEATURE_MATRIX.md`.

## Panel profile HTTP milestone — 2026-12-11

The first two real Vue business endpoints are now routed in Rust:
`GET /api/v1/auth/me` and `GET /api/v1/user/profile`. They validate the exact
original bearer-header errors, HS256/384/512 signature at the current time,
live non-deleted user, active status, password-derived token version, unbindable
setting switches, backend mode and session-binding fingerprint before loading
avatar/auth-identity projections from the real schema. Success uses the original
`{code:0,message:"success",data:…}` envelope; middleware failures use the
original string-code envelope.

Actual executed evidence:

- `cargo test -p sub2api-server --test profile_projection` | **9 passed**
  (pure DTO/nullability/source/settings/monetary/timestamp/notify-email cases).
- `cargo test -p sub2api-server --test panel_auth` | **3 passed** (header and
  opt-in local configuration contracts).
- `SUB2API_LOCAL_DB_TESTS=1 cargo test -p sub2api-server --test panel_postgres
  -- --ignored --test-threads=1` | **3 passed** against
  `sub2api_rust_panel_test`, covering real JWT+DB profile success, expiry,
  revocation, missing/inactive user, backend mode, session-binding mismatch,
  unsupported rate limiter, avatar and auth-identity projection.
- Store avatar/identity source: `cargo test -p sub2api-store --test profile_postgres
  -- --ignored` | **6 passed** (previously authored; root re-ran 6/6 here).
- Full default workspace, strict Clippy `-D warnings`, formatting, doctests and
  release build all passed on the integrated tree.

At this profile milestone, login/refresh/logout/registration were not yet wired. The current authentication delta is tracked in `RUST_FEATURE_MATRIX.md`: database-backed login and process-local token handling now exist, but durable sessions, captcha, MFA and OAuth are not complete. Redis-backed panel rate limiting (an enabled limiter returns 503), last-active touch writes and admin endpoints were outside this milestone. No production database or deployment is claimed. The store is limited to numeric loopback and the Vue project was not edited.

## Authenticated usage-list core — 2026-12-11

Added `GET /api/v1/usage` as one bounded P3.1 slice: a real JWT is required, SQL count and page are bound to the authenticated `user_id`, and both reads share one read-only Repeatable Read snapshot. Pagination matches the Go defaults (page 1, size 20; `page_size`/`limit` up to 1000) and orders by `created_at DESC, id DESC`. The explicit response projection contains core user billing/token fields but omits upstream model and account-rate internals; it is not the complete Go DTO.

Test-first evidence: `usage_list_is_paginated_and_scoped_to_authenticated_user` was run against the local disposable PostgreSQL before routing existed and failed at the observable assertion (`404`, expected `200`). After the route and store implementation, it passed with owner-vs-other-user rows, default page size and `limit` alias, total/page/page-count, descending order across two pages, RFC3339Nano-compatible fractional timestamp trimming, omitted internal fields, and explicit rejection of unsupported filters. The test first caught the timestamp mismatch (`.123400Z` rather than Go-compatible `.1234Z`); SQL now trims trailing fractional zeroes. `panel_auth_headers_have_original_string_error_envelopes_before_database_use` also covers the unauthenticated route and the filter/auth precedence: its pre-fix result was `400` rather than the expected `401`, now corrected to authenticate before parsing filters. The full opted-in panel PostgreSQL suite then passed **17/17**:

```powershell
$env:SUB2API_LOCAL_DB_TESTS='1'
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1
```

After the final read-only transaction and auth-order changes, the opt-in PostgreSQL panel suite passed 17/17 again, and all of the following passed:

```powershell
cargo test --workspace --offline --locked
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo fmt --all --check
cargo build --release --offline --locked -p sub2api-server
```

The auth-order regression initially returned `400` for an unauthenticated request with a filter; it now returns `401` before filter parsing. Advanced filter/date/timezone validation and sorting are P3.2; full DTO/localization, detail, errors, stats and dashboards are later P3 work. This route does **not** wire relay to usage recording or settlement. All test fixtures are synthetic; the rows left by the deliberate RED run were removed from the disposable local database.

## Requested-model filter — P3.2a, 2026-12-11

Test-first: the extended PostgreSQL HTTP test inserted a row whose storage `model` was `mapped-middle` but whose `requested_model` was `owned-middle`, then `GET /api/v1/usage?model=owned-middle` failed with the intended behavioral RED (`400`, expected `200`). The implementation now follows Go's exact requested-model expression for both filtering and projection: trim `requested_model`, fall back to stored `model` when blank, then use exact equality. The same owner predicate remains mandatory in both the count and item queries. Tests also prove `mapped-middle` does not match, blank requested-model fallback matches the stored model, foreign-user rows stay invisible under filters, and `group_id` was explicitly rejected at that cursor.

The complete opted-in panel PostgreSQL suite passed **17/17**, panel auth boundary tests **3/3**, full workspace tests, strict Clippy, formatting, and server Release build after this change. No new migration or dependency was introduced. The next cursor is P3.2c group filtering; request/billing/date/sort filters are still unimplemented.

## API-key usage filter — P3.2b, 2026-12-11

Test-first: `GET /api/v1/usage?api_key_id=<owner-key>` initially failed with the intended RED (`400`, expected `200`). The implementation trims/parses signed base-10 IDs and checks a live key's owner in the same read-only Repeatable Read transaction as the count and rows. Real-PostgreSQL assertions pass for an owned key, intersection with `model`, `403` for another user's key, `404` plus `API_KEY_NOT_FOUND` for both nonexistent and soft-deleted keys, and `400` with `Invalid api_key_id` for malformed input. The authenticated user condition remains in both count and item SQL.

After implementation, the opt-in panel PostgreSQL suite passed **17/17**, auth boundary tests **3/3**, full workspace tests, strict Clippy, formatting, and optimized server build. No migration or dependency was added.

## Group usage filter — P3.2c

`cargo test -p sub2api-server --test panel_postgres --offline --locked usage_group_filter_keeps_only_the_users_rows_in_a_shared_group -- --ignored --test-threads=1` initially returned `400` where the test expected `200`, then passed after adding the shared SQL predicate for count and items. The HTTP test verifies the caller’s row and exact count in a shared exclusive group, intersection with model and API key, an empty result for an unknown positive group ID, unfiltered results for a negative ID, and `400 Invalid group_id` on signed integer overflow. The test cleans up the synthetic rows before checking the response assertions.

With `SUB2API_LOCAL_DB_TESTS=1`, the serial `panel_postgres` suite passed **18/18**. The default workspace suite, strict Clippy, formatting check and optimized server build also passed.

## Request and billing usage filters — P3.2d

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_request_and_billing_filters_include_legacy_rows -- --ignored --test-threads=1` first returned `400` before the filter keys were accepted, then returned all 8 owned rows instead of the expected 2 before the predicates were implemented. After implementation, the test passed: it checks all six request types, precedence over `stream`, legacy stream/WebSocket matching, compaction, signed 8-bit billing type, billing mode fallbacks (NULL or empty mode with image count), exact totals and owner isolation. Invalid values return their Go validation messages. Dates and sorting remain out of scope.

The full serial `panel_postgres` suite passed **20/20** and `panel_auth` passed **3/3**. `cargo test --workspace --offline --locked`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`, and `cargo build --release --offline --locked -p sub2api-server` passed. No migration or dependency changed.

## Date, timezone and sort usage filters — P3.2e

The PostgreSQL HTTP test `usage_date_timezone_and_sort_follow_go_list_contract` first failed because `start_date` was explicitly unsupported (`400`, expected `200`). It now covers local-date half-open bounds, omitted/invalid timezone fallback to the Go default `Asia/Shanghai`, a 23-hour America/New_York DST day, exact date-format errors, default created-at ordering with ID tie-breaks, requested-model ordering, invalid sort-column fallback to ID and invalid sort-order fallback to descending. PostgreSQL performs timezone conversion from its IANA timezone catalog; no new dependency or migration was introduced. The configurable Go server-timezone setting is not yet ported.

After implementation, the serial `panel_postgres` suite passed **20/20**, `panel_auth` passed **3/3**, and the complete workspace test suite, formatting, strict Clippy and optimized server build passed.

## Flattened regular-user usage DTO — P3.3a

The HTTP PostgreSQL test `usage_list_projects_regular_user_scalar_dto_without_admin_fields` first failed on the intended Go-compatible `request_id` contract: SQL `NULL` must serialize as `""`, not JSON `null`. It then verifies nullable fields remain present as `null`, `omitempty` fields are absent, legacy and explicit request types normalize like Go, requested reasoning effort takes precedence, and admin/upstream fields remain absent. Legacy rows may have `image_count IS NULL`; the projection now coalesces it to zero, preserving the Go DTO's integer default.

## Embedded user relation — P3.3b1

The PostgreSQL HTTP test `usage_list_embeds_the_authenticated_user_shallow_dto_without_admin_notes` first failed because the `user` relation was absent. It now verifies the nested identity and user-visible balance, concurrency, permissions list, notification preferences, and recharge fields while proving `password_hash`, `notes`, TOTP material, and admin permission controls are omitted. The relation uses the already authenticated user identity; no unrelated account or admin DTO is exposed.

The serial `panel_postgres` suite passed **22/22**, `panel_auth` passed **3/3**, and workspace tests, formatting, strict Clippy and the optimized server build all passed. Existing unrelated PostgreSQL tests once failed transiently with query deadlines/connection errors under concurrent compilation; the isolated rerun and complete serial suite then passed.

## Usage list relations and response model — P3.3b2

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_list_embed -- --ignored --test-threads=1` reproduced two behavioral failures. The API key relation was missing and `user.allowed_groups` was an empty array where Go's shallow association returns null. Both tests then passed.

The full serial panel suite (`cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1`) passed **23/23**. Coverage includes localization, foreign or deleted relation omission, hidden internal fields, and response-model precedence through the upstream response model, upstream routed model, and stored model. An equal model and boolean-false or string-valued channel flags leave the response field absent.

## Usage detail and ownership — P3.4

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_detail_returns_only -- --ignored --test-threads=1` failed with HTTP 404 for the owned record and then passed after implementing the route. Coverage includes requested and final models, scalar values, omitted private fields and list relations, and Go-compatible error envelopes for malformed, missing and foreign IDs.

The serial panel suite passed **24/24** and `cargo test -p sub2api-server --test panel_auth --offline --locked` passed **3/3**, including authentication before usage ID parsing. Workspace tests, `cargo fmt --all --check`, strict all-target Clippy and the release server build passed.

## User usage statistics — P3.5

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_stats_aggregates -- --ignored --test-threads=1` failed with HTTP 404 and passed after the route was implemented. The test covers owner isolation, exact token and cost sums, null durations, empty results, requested-model and API key filters, the `week` upper bound, and inclusive local dates in `America/Los_Angeles`. The serial panel suite passed **25/25**.

## Dashboard usage trend — P3.6a

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_dashboard_trend_groups -- --ignored --test-threads=1` failed with HTTP 404 and passed after implementation. The fixture spans midnight in `Asia/Shanghai` while remaining on the same date in `America/Los_Angeles`. Assertions cover hour, ISO-week and daily fallback buckets, date labels, owner scope, foreign API key rejection and an empty series. The full serial panel suite passed **26/26**.

## Dashboard model totals — P3.6b

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_dashboard_models_groups -- --ignored --test-threads=1` failed with HTTP 404 and passed after implementation. The test verifies requested-model grouping and legacy fallback, token order, scoped filtering, exact public cost and token totals, empty results and invalid model-source responses. The serial panel suite passed **27/27**.

## Dashboard snapshot and group totals — P3.6c

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_dashboard_snapshot_shares -- --ignored --test-threads=1` failed with HTTP 404 and passed after implementation. The test compares the bundled charts with the standalone endpoints and verifies independent section flags, RFC 3339 generation time, historical group names, ungrouped rows, empty arrays, and rejection of a foreign API key in a metadata-only request. The serial panel suite passed **28/28**. The workspace suite, formatting check, strict Clippy and release build also passed.

## Dashboard batch key costs — P3.6d

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_dashboard_batch_key_costs -- --ignored --test-threads=1` failed with HTTP 404 and passed after implementation. The test verifies Go's today and 30-day cost windows, idle keys, duplicate IDs, deleted and foreign keys, inconsistent historical ownership, empty maps, and the 100-ID input limit. The serial PostgreSQL suite passed **29/29**. The workspace suite, formatting check, strict Clippy and release build also passed.

## Dashboard overview — P3.6e

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_dashboard_overview_counts -- --ignored --test-threads=1` failed with HTTP 404 and passed after implementation. The test verifies live and active key counts, cumulative and current-day tokens and costs, duration averaging, five-minute RPM/TPM, owner isolation, group precedence and composite account fallback, zero-cost exclusion from platform totals, and omission of the empty platform breakdown. The serial panel suite passed **30/30**.

## User error detail — P3.7a

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_error_detail_obeys_visibility -- --ignored --test-threads=1` failed with HTTP 404 instead of the expected 403 before implementation and passed after implementation. It verifies the exact visibility switch, identical responses for missing and foreign records, the user-field whitelist, and suppression of metadata from an inconsistent foreign key reference. The serial panel suite passed **31/31**.

## User error list — P3.7b

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked usage_error_list_filters -- --ignored --test-threads=1` failed with HTTP 404 instead of the expected 403 before implementation. The focused `usage_error_` run passed both list and detail after implementation. The fixture covers local date edges, literal wildcard escaping, numeric status sorting, owner and key scopes, the 100-row page cap, and field omission. It retains client-visible policy blocks and business errors and excludes recovered calls and token-count records. The serial panel suite passed **32/32**.

## Daily API key usage — P3.8

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked daily_key_usage_scopes -- --ignored --test-threads=1` failed with HTTP 404 instead of 200 before implementation. The test passed after adding the route and query. It covers the half-open Los Angeles date window, Shanghai buckets, both cost fields, cache-write naming, default days, empty results, tombstones, malformed arguments and owner isolation. The serial panel suite passed **33/33**.

## Configurable server timezone — P3.9

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked configured_timezone_drives -- --ignored --test-threads=1` first failed because runtime configuration rejected `timezone`. After implementation the fixture verified a configured `Pacific/Honolulu` fallback for an invalid request timezone, UTC date bounds with local hourly buckets, and the `-10:00` public UTC offset. The serial panel suite passed **34/34**, and the real-PostgreSQL public-settings suite passed **4/4**.

## Authenticated panel rate limits — P3.10

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked panel_rate_limits_stack -- --ignored --test-threads=1` failed with HTTP 503 before implementation and passed with process-local counters. The test uses one shared router across requests and verifies authentication, a separate budget per user, the heavy budget shared across routes, the global charge on heavy rejection, the configured admin exemption and the `Retry-After` range. The serial panel suite passed **35/35**.

## Self-service profile writes — P3.11

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked profile_write_preserves -- --ignored --test-threads=1` failed with HTTP 404 before implementation and passed after mounting `PUT /api/v1/user`. The fixture verifies JWT owner scope, preservation of balance and role, threshold and avatar clearing, and unchanged data after invalid avatar input. A second HTTP fixture verifies JPEG compression, stored size and SHA-256, email identity backfill and rollback of both user and avatar changes on a conflicting identity. The serial panel suite passed **37/37**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Self-service password change — P3.12

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked password_change_revokes -- --ignored --test-threads=1` reached the expected HTTP 404 before implementation. After mounting `PUT /api/v1/user/password`, the same fixture passed through login, wrong-password and short-password rejection, bcrypt persistence, invalidation of both issued token types, old-password rejection and login with the new password. The store regression verifies a single winner when two transactions use the same previous hash. Successful audit omits request bodies and credentials. The serial panel suite passed **39/39**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## User platform quota reads — P3.13

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked platform_quota_read_is_owner_scoped_and_expires_each_window_in_the_view -- --exact --ignored --test-threads=1` failed with HTTP 404 before implementation. `cargo test -p sub2api-server --test panel_postgres --offline --locked platform_quota_read -- --ignored --test-threads=1` passed after mounting the route. The fixture covers the Honolulu offset, owner and soft-delete scope, null and explicit zero limits, absent and expired windows, and preservation of stored usage. The serial panel suite passed **40/40**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## TOTP status and verification method — P3.14

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked totp_reads -- --ignored --test-threads=1` failed with HTTP 404 and passed after mounting the two authenticated routes. Exact response assertions cover the optional integer Unix timestamp, independent global and per-user flags, and the administrator password rule with email verification enabled. The serial panel suite passed **41/41**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Password login with TOTP — P3.15

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked totp_login_requires -- --ignored --test-threads=1` failed with HTTP 404 before the route was added. Afterward the fixture verified the Go challenge shape, synthetic Go AES-256-GCM ciphertext in PostgreSQL, one successful completion across two concurrent submissions, rejection on replay, and refresh after TOTP. Rust requires a new login when a session created without TOTP is refreshed after the account becomes subject to it.

`cargo test -p sub2api-server --lib --offline --locked totp_login::tests` passed the RFC 6238 time-window fixture and deterministic challenge expiry, shared attempt limit and reset checks. A challenge lasts five minutes. Five incorrect codes across challenges for one user block further attempts for 15 minutes from the latest failure. This state is local to one process. The serial PostgreSQL panel suite passed **42/42**. Offline workspace tests, formatting, strict Clippy and the release build passed. Enrollment and OAuth binding remain open.

## Successful login activity — P3.16

With `SUB2API_LOCAL_DB_TESTS=1`, the expanded `cargo test -p sub2api-server --test panel_postgres --offline --locked totp_login_requires -- --ignored --test-threads=1` fixture first failed because `last_login_at` was null after successful login. The test passed after recording `last_login_at`, `last_active_at` and the canonical email identity after password-only login and after completed TOTP. It also checks that a pending challenge and wrong code leave timestamps and identity untouched, and refresh preserves the recorded timestamps. The write checks that the authenticated account is still active with the same credentials and uses a single bounded transaction. Existing email identity ownership is preserved. Database write failures are best-effort and leave the login response available. Provider first-bind grants remain open. The serial PostgreSQL panel suite passed **42/42**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Password-verified TOTP enrollment — P3.17

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked totp_enrollment_persists -- --ignored --test-threads=1` failed with HTTP 404 and passed after mounting setup and enable. It verifies wrong-password, cross-user and wrong-code rejection, one winning concurrent confirmation, encrypted storage, redacted audit and subsequent two-factor login. Unit tests cover setup expiry, replacement, credential version and failed attempts. Setup is process-local, with a five-minute lifetime, a 1,024-user capacity and five incorrect codes per setup. A failed or unconfirmed database commit after successful code verification requires rechecking enrollment status before starting a new setup. Email-based setup remains pending. The serial PostgreSQL panel suite passed **43/43**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Password-verified TOTP disable — P3.18

With `SUB2API_LOCAL_DB_TESTS=1`, the extended `cargo test -p sub2api-server --test panel_postgres --offline --locked totp_enrollment_persists -- --ignored --test-threads=1` returned HTTP 404 at the disable assertion and passed after mounting the route. The fixture rejects a wrong password, permits one concurrent write, verifies that the ciphertext and timestamp are cleared, rejects a pending TOTP login challenge, and resumes password-only login. The conditional update compares the active user's credentials and stored enrollment, then commits the cleared fields with one sanitized audit. Email-based disable requires the email workflow. The serial PostgreSQL panel suite passed **43/43**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## TOTP step-up and legacy administrator key revocation — P3.19

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked totp_step_up_protects -- --ignored --test-threads=1` first failed with HTTP 404 where the fixture expected the compliance gate to return 423. It passed after mounting the protected revoke route and the step-up verifier. The PostgreSQL fixture verifies role, compliance acknowledgement, wrong code, missing grant, session isolation, revocation and sanitized audit. A separate clock-controlled test verifies the exact expiry boundary, shared wrong-code limits with TOTP login, and binding to the current credential version and enrolled secret. Grant state is process-local and capped at 1,024 live grants. Legacy tokens without a session ID use a user-scoped grant. The revocation transaction rechecks the administrator and settings used to authorize it. The compliance acknowledgement management endpoints and other protected operations remain pending. The serial PostgreSQL panel suite passed **44/44**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Local verification email for TOTP — P3.20

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked totp_email_verification -- --ignored --test-threads=1` first returned HTTP 404 for `send-code`. It passed after authenticating the recipient, reading the original SMTP settings and sending to a loopback SMTP fixture. The test covers delivery to both synthetic users, the resend cooldown, the required-code response, replay and cross-user rejection, setup and disable, enrollment clearing and sanitized audit. Clock-controlled tests cover the 15-minute lifetime, the 60-second resend boundary, version binding and the five-attempt limit. The process-local cache holds up to 1,024 entries and the SMTP transport admits two concurrent sends with a three-second deadline per send. The endpoint waits for SMTP acceptance. Remote SMTP with TLS or authentication, shared state, localization and Go queue semantics remain pending. The serial PostgreSQL panel suite passed **45/45**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Registration request gates — P3.21a

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked password_registration_checks -- --ignored --test-threads=1` returned 501 where the test expected 403 for disabled registration. It passed after adding the request gates. The fixture checks backend mode before JSON parsing, invalid password length, default-closed registration, reserved email addresses, required invitation and email codes, five requests per minute, CAPTCHA configuration and the absence of a created user. The final regression preserved the earlier HTTP 501 contract without panel configuration. Requests that pass the new gates still return 501 pending the account transaction. The serial PostgreSQL panel suite passed **46/46**. Auth HTTP tests, offline workspace tests, formatting, strict Clippy and the release build passed.

## Password-only account creation — P3.21b

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked password_registration_creates -- --ignored --test-threads=1` returned 501 before the account transaction was implemented. The fixture then verified that two independent Rust application instances sharing PostgreSQL create only one account when Gmail and Googlemail aliases race. It checks the stored original email, user role, active status, Go bcrypt hash, balance, concurrency, RPM, signup source and login timestamps. The winner receives a token pair and can read its profile and sign in. The other request receives `409 EMAIL_EXISTS`. The transaction uses the Go lock names and FNV-1a hash, consults the existing live-address index and rechecks the settings used to authorize insertion. A lookup that exceeds the alias candidate cap without finding a conflict returns a service error. Existing data and migrations are reused. Invitation and email verification, non-allowlisted domain quotas, subscription and platform-quota grants, promo redemption and referral binding remain pending. The serial PostgreSQL panel suite passed **47/47**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Public registration email verification — P3.21c

With `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked public_registration_verification -- --ignored --test-threads=1` first returned 404 for `send-verify-code`. The passing fixture checks backend mode, disabled registration, existing inbox aliases, banned addresses, SMTP recipient and code, the countdown, case-insensitive cooldown, the separate send limit, rejection of wrong codes and wrong recipients, and exactly one account after concurrent submissions of the same code. The registration and TOTP caches each admit up to 1,024 entries and share a two-send SMTP limit. Codes expire after 15 minutes, the resend cooldown is 60 seconds, and five verification attempts are allowed. All code state is local to the process. HTTP success waits for unauthenticated loopback SMTP acceptance. Remote/TLS SMTP, localized templates and Go queue semantics remain pending. The serial PostgreSQL panel suite passed **48/48**. Offline workspace tests, formatting, strict Clippy and the release build passed.

## Invitation validation and atomic registration — P3.21d

Against the same disposable database with `SUB2API_LOCAL_DB_TESTS=1`, `cargo test -p sub2api-server --test panel_postgres --offline --locked invitations:: -- --ignored --test-threads=1` first failed on HTTP **404** for validation and **501** for invited registration (both expected 200). Both tests then passed. The expanded check `cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 invitations:: public_registration_verification` passed **4/4**.

The public preflight checks backend mode, the separate process-local 10/minute limit, disabled-before-parse behavior, exact code, type and stored status. Go's `auth_handler.go:541-587` does not check `expires_at` here. Registration checks it before consuming email verification; a bad invitation left the same delivered email code usable. Two independent Rust applications sharing PostgreSQL produced one user and one `400 INVITATION_CODE_INVALID`. The winner's ID and a timestamp were recorded, and the code's face value did not affect the signup balance. A deterministic stale preflight test changed expiry before insertion and verified rollback. Disabled invitations and duplicate email failures left the code unused.

The conditional update rechecks ID, code, type, state and expiry, whereas Go's `redeem_code_repo.go:324-339` checks only ID and state at update time. Rust reports database errors as service failures instead of classifying them as missing or invalid codes. No schema change, distributed rate limiter, frontend run or deployment. Local checks with two build jobs:

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 51 passed
cargo test --workspace --offline --locked -q  # 137 passed, opt-in suites excluded
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Registration domain quotas — P3.21e

`cargo test -p sub2api-server --test panel_postgres --offline --locked invitations::domain_quota -- --ignored --test-threads=1` first returned 501 for both the allowed first account and the occupied domain (expected 200 and 400). The two passing tests now cover sibling subdomains of a `co.uk` registrable domain across two applications, the winning invitation, reuse of the losing invitation after wildcard allowlisting, duplicate email precedence, rejection before sending mail, a stored uppercase apex with a root dot, soft deletion and separate `github.io` tenants. Domain checks use the original advisory lock name and a fresh READ COMMITTED statement before insertion. A non-empty suffix list containing only malformed entries causes a service error in Rust. Go ignores malformed entries and can interpret that case as an empty list.

The `golang.org/x/net v0.62.0` module matched `backend/go.sum`. Its `publicsuffix/table.go` pins [the February 6 snapshot](https://github.com/publicsuffix/list/commit/d6c92f1bbb7433e5db7b8405c25d4035fb8ff376). All 10,133 rules in [psl 2.1.187](https://crates.io/crates/psl/2.1.187) matched its ASCII rule set after punycode conversion. A local probe compared each rule at three depths plus eight additional cases against Go's `EffectiveTLDPlusOne` with the original fallback. The 30,407 ASCII cases matched. Of 457 extra literal Unicode cases, 297 initially differed. `cargo test -p sub2api-store --lib --offline --locked registration_domain_matches_go_public_suffix_rules` reproduced `child.公司.cn` instead of `公司.cn`. Keeping the original label boundaries and restricting suffix lookup to the ASCII rules fixed this case. The production helper matched all 30,864 cases on rerun. The differential probe was local. Nine representative checks remain in the Rust source.

The following local checks passed with `CARGO_BUILD_JOBS=2` and `SUB2API_LOCAL_DB_TESTS=1`.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 invitations:: password_registration public_registration_verification  # 8 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 53 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo fmt --all --check
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo build --release --offline --locked -p sub2api-server
```

## Signup platform quotas — P3.21f

The first two cases and the subsequent malformed-layer case returned HTTP 501 instead of 200. Removing the unsupported gate alone left zero users with quota rows where two were expected and an empty API list where one entry was expected. Both failures were reproduced before adding the write.

The snapshot uses the settings checked by account insertion. Go's `auth_service.go` and `user_platform_quota_defaults.go` apply the limits after commit. Rust uses a separate transaction on the same admitted connection, bounded by the store operation and statement deadlines. It writes at most 14 rows in a single statement. An existing non-null limit wins on conflict. Invalid JSON or an invalid typed limit discards only its configuration layer. The HTTP tests verify explicit zero, inheritance, overrides, empty and unknown platforms, unchanged snapshots after settings changes, empty usage windows and a batch rejected by `NUMERIC(20,10)`. In the latter case the new token still works, the invitation belongs to that user and no partial quota rows remain. The user can be left without limits, as in Go. There is no automatic retry.

Local PostgreSQL and workspace checks ran with `SUB2API_LOCAL_DB_TESTS=1` and `CARGO_BUILD_JOBS=2`.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked signup_platform_quotas -- --ignored --test-threads=1  # first two cases failed with 501
cargo test -p sub2api-server --test panel_postgres --offline --locked malformed_layer_leaves_the_other_quota_layer_intact -- --ignored --test-threads=1  # 501
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 signup_platform_quotas::global_and_email signup_platform_quotas::malformed_layer  # missing rows before persistence
cargo test -p sub2api-server --test panel_postgres --offline --locked signup_platform_quotas -- --ignored --test-threads=1 --nocapture  # 3 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 56 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Default subscriptions at signup — P3.21g

The first two HTTP cases returned 501 instead of 200. After removing the gate, all four cases still failed on missing subscriptions. The tests check the new user's group access and the stored terms. They cover an email list replacing global defaults, fallback after invalid input, missing or non-subscription groups, duplicate terms across a New York DST change, and the UTC expiry cap at `2099-12-31T23:59:59Z`.

The account and invitation commit before any grant. Rust processes each entry in its own transaction, with the 64 KiB settings limit and a total operation deadline for the list. A held group row lock forced a 250 ms statement timeout. After a confirmed rollback the following term and quota were written. With an 800 ms list deadline the preceding term survived, the later renewal was skipped and the quota was written on a replacement connection. Both tests used one pool slot and one admission permit. A batch may be partial, and an uncertain commit is never retried. These checks cover signup only. Existing expired subscriptions, ambiguous DST wall times and distributed cache invalidation were not tested.

Local runs used `SUB2API_LOCAL_DB_TESTS=1` and `CARGO_BUILD_JOBS=2`.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked signup_subscriptions -- --ignored --test-threads=1  # 2 failed with 501
cargo test -p sub2api-server --test panel_postgres --offline --locked locked_group_does_not_abort_later_terms_or_platform_quotas -- --ignored --test-threads=1  # 0 rows instead of 1
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 invitations::signup_subscriptions  # 4 failed before persistence
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 --nocapture invitations::signup_subscriptions  # 4 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 60 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Registration promo codes — P3.21h

The new `POST /api/v1/auth/validate-promo-code` route follows `auth_handler.go` and the Vue form. The disabled switch precedes body validation. A missing switch enables promos. Whitespace-only input returns `PROMO_CODE_INVALID`. The query trims the input and matches case-insensitively. Preflight omits a zero bonus and leaves the usage count unchanged. Tests cover backend mode, the process-local ten-per-minute limit, and expired, disabled and exhausted codes in that order of precedence. Rust returns a service error on database failure. Go can default to enabled on a settings error or return an invalid code on a lookup error.

Two separate applications registered against a locked final use. Both accounts committed and claimed their respective invitations. Only one balance increased from 2.25000000 to 3.48456789. The 1.23456789 bonus matched the recharge increase and the only usage row. PostgreSQL does the arithmetic in `NUMERIC`. A separate test observed the actual lock wait and expired the code before release. Integer overflow on the usage counter rolled back the credit and usage record, preserving the account, quota, invitation and profile access. A failed quota snapshot did not prevent a later credit. The new identity is read inside the credit transaction and returned on confirmed commit. An uncertain commit leaves the original response balance and is never retried. Distributed cache invalidation remains unverified.

Local runs used `SUB2API_LOCAL_DB_TESTS=1` and `CARGO_BUILD_JOBS=2`.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked signup_promos -- --ignored --test-threads=1  # 4 failed with 404, 501 or missing credit
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 invitations::signup_promos::preview invitations::signup_promos::promo_expiring  # preview passed, expiry case returned 501
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 --nocapture signup_promos::failed_quota signup_promos::promo_expiring signup_promos::last_slot  # 3 failed before crediting
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 --nocapture invitations::signup_promos invitations::signup_subscriptions invitations::signup_platform_quotas  # 13 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 66 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Signup affiliate profiles and inviter binding — P3.21i

The Go reference is `auth_service.go:272-301`, `affiliate_service.go:293-336` and `affiliate_repo.go:79-115,928-956,1145-1154`. The tests use the existing PostgreSQL tables and synthetic users only. With no code, a disabled or absent switch, a malformed stored code or an unknown code, signup still creates an unbound profile with the Go 12-character alphabet and zero counters. The store uses OS randomness and at most 12 attempts. A concurrent writer inserted a custom profile with an existing inviter between account creation and affiliate initialization. Neither the code nor the relationship was overwritten.

Two independent application instances used the same mixed-case custom referral code and raised the inviter count from five to seven without changing rebate balances or ledger rows. An integer overflow rolled back binding only. The new account retained its invitation, profile and later promo credit. A failed or uncertain profile transaction skips binding rather than attempting another profile creation. Payment rebates and withdrawals were not exercised. No new HTTP route or migration was needed.

Local runs used `SUB2API_LOCAL_DB_TESTS=1` and `CARGO_BUILD_JOBS=2`.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked signup_affiliates -- --ignored --test-threads=1  # 3 failed: missing profiles and 501
cargo test -p sub2api-server --test panel_postgres --offline --locked existing_profile_and_first_inviter -- --ignored --test-threads=1  # 501
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 invitations::signup_affiliates  # after removing gate: 3 missing-row failures, 1 passed
cargo check --offline -p sub2api-server  # passed; lockfile adds only an existing getrandom 0.3.4 dependency to the store
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 --nocapture invitations::signup_  # 17 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 70 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Email first-bind recovery at completed login — P3.22a

Reference: `auth_oauth_email_flow.go:492-500`, `auth_service.go:1042-1190`, `auth_oauth_first_bind.go:42-104`, `setting_parse.go:1223-1312`, and migration 110. Four HTTP cases initially reached successful authentication but found zero rather than one eligible `email`/`first_bind` claim. Two applications now add 1.23456789 to 12.5, raise concurrency from four to six, and grant two plus four calendar days once. A later login after a settings change cannot repeat it. Other provider and signup claims do not suppress the grant. The original login response uses its pre-grant user snapshot and total recharge is unaffected.

A pending TOTP challenge, a wrong code, login backfill, other identity sources, another owner and an uppercase switch do not grant. The transaction rechecks active credentials and identity ownership. A missing second group rolls back even the first term and the claim. A subsequent login succeeds with corrected settings and global fallback values. This differs from per-term best-effort signup. Defaults use the baseline 0 and 5 when provider values are absent or malformed. Negative balance and nonpositive concurrency fall back to global settings. Original configuration-file overrides and distributed cache invalidation are not implemented. Rust treats non-finite amounts as zero and limits each setting and the identity source to 64 KiB.

Activity commits independently before attempting the grant. A one-connection, one-permit fixture verified that a 65,537-byte setting and a SQL integer overflow leave activity intact and no partial grant. Unconfirmed connections are discarded, and a later successful attempt releases a reusable connection. No immediate retry is attempted. No new endpoint or schema change.

Local runs used `SUB2API_LOCAL_DB_TESTS=1` and `CARGO_BUILD_JOBS=2`.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked first_bind:: -- --ignored --test-threads=1  # RED: 4 missing-claim failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 --nocapture first_bind:: signup_subscriptions:: totp_login_requires  # 9 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked first_bind::oversize -- --ignored --test-threads=1 --nocapture  # 1 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 75 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Authenticated email binding codes — P3.22b

Reference: `backend/internal/server/routes/user.go:24,43`, `handler/user_handler.go:246-248,350-375`, `service/auth_email_binding.go:95-181`, `service/auth_service.go:1209-1229`, `service/email_service.go:328-383`. The Vue form sends `{email}` via `frontend/src/api/user.ts:100-102` and does not expect the signup countdown. These are source comparisons and local Rust HTTP tests, not a browser run.

Before mounting `POST /api/v1/user/account-bindings/email/send-code`, the four new cases saw 404 rather than 401 or 200, or no `EMAIL_BLOCKED` reason. They passed after the handler was added. A fifth case checks a Googlemail address under a Gmail dot/plus variant: the conflict returns 409 without opening an SMTP connection. The remaining checks cover authentication before body parsing, backend mode, invalid and oversized bodies, reserved domains, blacklist and strict suffix precedence even with signup quotas enabled, exact conflicts on an owner's alias, soft deletion, malformed policy and non-loopback SMTP rejection.

The loopback fixture receives a six-digit message for the exact lowercased address while signup and email verification are disabled and the signup CAPTCHA switch is on. A different alias is a distinct delivery address. Signup and binding share a 60-second cooldown and a 15-minute process-local code; TOTP has its own key. The success envelope contains no code or countdown. Neither credentials nor email identities change. Rust accepts a conservative ASCII subset and fails closed on malformed policy. Distributed storage, remote mail, localization and the bind write remain open.

Commands ran with `SUB2API_LOCAL_DB_TESTS=1` and `CARGO_BUILD_JOBS=2`. The two PostgreSQL suites ran serially on the guarded disposable database. The router method/path count increased from 44 to 45 excluding `/readyz`.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding:: -- --ignored --test-threads=1  # RED 4 failed, then GREEN 4 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding:: public_registration_verification totp_email_verification totp_step_up_protects password_registration_checks  # 9 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 80 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Authenticated email binding and replacement — P3.22c

References: `backend/internal/handler/user_handler.go:240-244,277-311`, `service/auth_email_binding.go:17-74,194-362`, `service/auth_oauth_email_flow.go:87-101`, `repository/user_repo.go:1290-1335`, `service/auth_service.go:1919-1926`, `server/middleware/audit_log.go:332-360`, and `frontend/src/components/user/profile/ProfileIdentityBindingsSection.vue:641-668`. The local tests use the real Rust HTTP router, disposable PostgreSQL and six-digit codes delivered to loopback SMTP, not the Vue browser or a real mail service.

The first five cases failed on the missing route (404 or no `PASSWORD_INCORRECT` reason). After wiring `POST /api/v1/user/account-bindings/email`, they passed. A valid code is bound to the exact normalized address and is consumed even if later policy or password checks fail. A synthetic account can set a password and receive first-bind balance, concurrency and subscription defaults once. The response includes the updated user, existing OIDC binding and new email binding. An existing real mailbox requires the old password and never earns a new grant. Two local refresh sessions are removed and the old access token fails. No replacement tokens are issued.

One competing alias wins; the other returns 409. Another fixture holds the Go-compatible advisory lock, observes the blocked database writer and changes the stored password. The stale writer returns 401 and preserves that change. Tests also cover same-address metadata retention and rehashing, disabled grants, a foreign identity and rollback of a failed grant. A stricter audit assertion initially found zero actions because the POST `.create` suffix was missing. The fixed action is `user.account_bindings.email.create`; request body and masked credential columns are empty.

The transaction uses READ COMMITTED and checks live credentials in the update predicate. There is no automatic retry on an unknown commit. Refresh cleanup and profile extras loading occur after commit; a later profile read error cannot undo the bind. Codes and session cleanup are process-local. The ASCII address subset, bcrypt generation limit of 72 bytes, local SMTP and lack of full failure auditing remain experimental limits. This adds one baseline method/path (45 to 46, excluding `/readyz`), not a full authentication parity claim.

Local commands with `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2` (database suites serialized; full checks repeated after the audit fix):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::write:: -- --ignored --test-threads=1  # RED 5 failed, GREEN 5 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding:: first_bind:: password_change_revokes password_registration_creates_one_account profile_write_preserves  # 21 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::write::replacement_requires -- --ignored --test-threads=1  # RED 0 vs 1 matching audit, GREEN 1 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 88 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 138 passed, opt-in suites excluded
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Third-party sign-in removal and refresh rotation — P3.22d

References under `backend/internal`: `handler/user_handler.go:316-348`, `service/user_service.go:431-465,789-846,886-901`, `repository/user_profile_identity_repo.go:363-403`, `service/auth_service.go:1928-1971`, `repository/mcp_oauth.go:53-66,206-219` and `server/middleware/audit_log.go:230,332-360`. Vue calls `frontend/src/api/user.ts:113-115` and uses the returned profile in `frontend/src/components/user/profile/ProfileIdentityBindingsSection.vue:580-590`.

Before mounting DELETE, four HTTP tests returned 404. The fifth first exposed a fixture SQL parameter used as both varchar and text. After fixing its casts and restoring the interrupted synthetic fixture on the disposable database, that case returned 404 instead of 200 as well. All five then passed against PostgreSQL. Axum needs an explicit DELETE on the static email route to reach the same invalid-provider response. This and the wildcard handler count as one Go pattern, increasing the baseline count from 46 to 47, excluding `/readyz`.

The profile and transaction share the last-method decision. Two OIDC subjects are one method. An OAuth signup with a display-only email cannot remove its last provider; an eligible email identity can enable removal. A reserved address is never a fallback. Racing OIDC and DingTalk removals leave one method and return one success and one 409. The transaction locks the active owner, checks credentials, then locks bounded identity and avatar records before reading their sizes and contents. It preserves unrelated owners, other providers and adoption choices. Migration 108 cascades channel deletion. A sanitized success audit uses the Go route template. Unlike separate Go repository and service calls, MCP revocation here shares the removal transaction: a blocked grant update timed out and rolled back removal and audit, left refresh usable and allowed retry.

Actual removal revokes both user and admin MCP grants and clears local refreshes. Absence is idempotent and does not clear later logins. A previously issued access JWT remained usable because the email and password hash did not change. A separate failing test reproduced a local refresh that could recreate a session after user revocation during database I/O. The in-flight token is now reserved in the original bounded map, consumed once, checked at successor insertion under the same lock, and removed on cancellation. No mutex spans I/O. Other users can rotate and a subsequent fresh login still works. This is not distributed revocation, full replay-family tracking or Vue browser acceptance.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`, fixed loopback fixture only):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::unbind:: -- --ignored --test-threads=1  # 4 HTTP failures plus 1 fixture error
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::unbind::unbind_clears_owned -- --ignored --test-threads=1  # corrected fixture, 404 vs 200
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::unbind::  # 5 passed
cargo test -p sub2api-server --lib --offline --locked revocation_during_refresh  # RED: an in-flight refresh survived user revocation
cargo test -p sub2api-server --lib --offline --locked refresh::tests::  # 6 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding:: first_bind:: refresh profile_write  # 26 passed after transaction refactor
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 93 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 140 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## User-initiated session revocation — P3.22e

References under `backend/internal`: `server/routes/auth.go:251-260`, `handler/auth_handler.go:745-767`, `handler/auth_session_revocation_test.go:18-68`, `service/auth_service.go:1919-1951,1959-1970`, `repository/mcp_oauth.go:53-69,206-219`. `frontend/src/api/auth.ts:332-339` posts without a body and consumes the nested message. The Go test name mentions invalidation, but its assertion keeps TokenVersion unchanged. The Rust proof checks that the original access JWT still reads `/api/v1/auth/me` and the PostgreSQL user row version (`xmin`) is unchanged. No password, identity or synthetic token-version update is performed.

The first three router tests returned 404 instead of 401, 500 and 200. A missing or invalid access token and the backend-mode guard leave refresh sessions and MCP grants untouched. A body-free request from one account removes both its initial and rotated refresh sessions and marks its user and admin grants revoked. Another account can still refresh and retains its grant, even when a repeat request supplies that other ID. Repeat calls preserve existing revocation timestamps. A fresh login can rotate normally.

When an MCP grant is locked, the update times out and both grants remain open. Unlike identity removal, explicit revocation clears refreshes first. It returns the Go 500 error, the old refresh stays invalid and retry after releasing the lock succeeds. A fourth case observes the revoke request waiting on the authorization issuer's owner lock via `pg_blocking_pids`. It verifies refresh rejection while blocked and revocation of the newly committed grant after the lock is released. These checks cover one Rust process and a local PostgreSQL database, not Redis propagation or a real Vue browser. The baseline gains one method/path, 47 to 48 of 743.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::revoke_sessions:: -- --ignored --test-threads=1  # RED: 3 HTTP failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::revoke_sessions:: email_binding::unbind::  # 8 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::revoke_sessions::  # 4 passed including concurrent issuance
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 97 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 140 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Bound access JWT mismatch — P3.22f

Baseline under `backend/internal`: `server/middleware/jwt_auth.go:88-106`, `server/middleware/session_binding.go:55-103`, `server/middleware/request_metadata.go:10-25`, `service/session_binding.go:23-35`, `service/auth_service.go:1910-1917`, `service/audit_log_service.go:70-88`. The audit schema is `backend/migrations/180_audit_logs.sql:8-26`.

Four HTTP assertions failed before the change. An original access JWT rejected for a changed agent left its rotated refresh usable (200 rather than 401); backend mode returned 403 before binding; an invalid byte in an otherwise equivalent agent caused a false rejection (401 rather than 200); and the audit query found zero events instead of one. The fixes apply through the common panel authentication boundary, with no new endpoint. Login, rotation and access use the same valid-UTF-8, trimmed 512-byte agent prefix. A separate login for the same account can refresh after the first family is revoked, and an MCP grant remains open. Disabled binding and unbound JWTs still work.

The mismatch audit uses the signed actor, method, Go-style route template, socket address, bounded agent and status 401. Tests cover both DELETE routes, a parameterized error detail GET and a POST. No raw URL, path parameter, query, request body or authorization header is copied. The Rust write runs inline under existing store limits with a 150 ms transaction-local lock timeout, unlike the Go async queue. A table lock test verifies rejection, revocation and a subsequent successful audit after the lock is released. Audit failure emits a fixed diagnostic without credentials. No forwarded address is trusted; the full Go proxy chain and distributed family invalidation remain unverified.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::session_binding:: -- --ignored --test-threads=1  # RED: 4 behavioral failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::session_binding:: backend_mode_and_session_binding_use_stored_settings  # 5 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 session_binding email_binding::revoke_sessions::  # 12 passed, including 7 new binding cases
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 104 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 140 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Third-party binding URL preparation — P3.22g

Baseline under `backend/internal`: `server/routes/user.go:20-26,46`, `handler/user_handler.go:235-238,250-274`, `handler/user_handler_test.go:776-818`, `service/user_service.go:39-40,56,407-425,855-912`, `server/middleware/audit_log.go:164-178,332-359`. The Vue client (`frontend/src/api/user.ts:141-177`) builds its own URL, defaults to `/profile`, adds a WeChat mode when applicable and calls `prepareOAuthBindAccessTokenCookie` before navigation. This API defaults to `/settings/profile` instead; testing it is not proof of browser integration.

Four initial router tests returned 404 in place of 401, 200, 400 and 200. The mounted POST authenticates before the bounded 16 KiB JSON body, requires a provider, and returns `provider`, `authorize_url`, `method: GET`, and `use_browser_redirect: true` under `data`. It accepts LinuxDo, OIDC, WeChat and DingTalk with case and whitespace normalization. An email or unsupported provider fails before redirect validation. Request, validation and size errors are distinct. No Location or Set-Cookie is emitted. PostgreSQL snapshots and a real refresh confirm that preparation does not rewrite the user, attach identities, create pending sessions, or revoke local sessions or MCP grants. Only authenticated handler outcomes are recorded as `user.auth_identities.bind.start.create`, without the body or query. Failure to write a contended audit does not change the response; the next request can record normally.

A local Go comparison (`GOPROXY=off`, `GO111MODULE=off`, `go run target/p322g-check-addresses.go`) extracted the three pure functions at `user_service.go:855-912` and the default path from commit `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, with local error sentinels. All four default URLs, nested query encoding (UTF-8, space, plus, percent, ampersand, fragment, tilde and asterisk), 2048-byte boundary, four invalid destinations and four invalid providers matched the Rust fixtures. The generated comparison file stays untracked. Unlike the Go preparer, Rust additionally rejects backslashes and embedded ASCII controls. The fixed local path contains only the selected provider and two query keys. No provider redirect, OAuth callback or browser acceptance is claimed. Baseline coverage increases from 48 to 49 of 743 method/path patterns.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::identity_start:: -- --ignored --test-threads=1  # RED: 4 missing-route failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::identity_start:: email_binding::session_binding::  # 11 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::identity_start:: email_binding::session_binding:: email_binding::unbind::  # 17 passed including audit contention
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 109 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 140 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## OAuth binding cookie and local logout — P3.22h

References under `backend/internal`: `server/routes/auth.go:251-260`, `handler/auth_linuxdo_oauth.go:33-41,1012-1018,1064-1086,1166-1184`, `handler/auth_linuxdo_oauth_test.go:316-335`, `handler/auth_handler.go:722-742`, `handler/auth_oauth_pending_flow.go:1480-1531`, `handler/auth_oauth_logout_test.go:15-68`. Vue posts without a body in `frontend/src/api/auth.ts:317-322` before navigating in `frontend/src/api/user.ts`. These are synthetic Axum requests against a disposable local database, not a browser test.

The initial five tests failed on three missing-route 404s and two absent deletion headers. A real password login now yields a usable handoff: only the authenticated bearer is copied into `oauth_bind_access_token`, not a request cookie or body field. A validated unpadded compact JWT already uses unreserved URL characters. The 204 has no body or Location. The header is marked sensitive, with no Domain, `Path=/api/v1/auth/oauth`, `Max-Age=600`, `HttpOnly` and `SameSite=Lax`. Bad, absent, backend-blocked, stale or mismatched credentials cannot issue a cookie. A changed fingerprint also revokes the bound refresh and records the route without credentials. The first mismatch fixture omitted both socket and User-Agent, which deliberately bypasses the check in Go (`server/middleware/session_binding.go:74-77`). Supplying a different socket and agent exercised rejection without changing the shared guard.

The experimental panel still listens only on loopback HTTP. HTTPS in the URI or any forwarded protocol entry may add Secure, including repeated or comma-separated hints; none can disable it, authenticate a user, set the domain or override the peer. Go checks TLS or one trimmed forwarded value. This is not a production TLS or trusted-proxy implementation. Browser cookie-size limits and real navigation have not been verified.

`/auth/logout` is outside the binding cookie path. It sends the deletion with the original scope and `Max-Age=0` even without an incoming cookie. Ordinary preferences and binding cookies no longer block local logout. A regression test caught an overly broad name match returning 501 for unrelated preferences; exact comparison uses the 31 other OAuth state names from the baseline, across all Cookie headers. When they are supplied the submitted local refresh is still revoked and the binding cookie expired, but 501 remains explicit. This does not consume pending database state or expire the other 22 cookies cleared by Go. The Go and Rust route comparison increased mounted coverage from 49 to 50 of 743 patterns; no provider GET or callback was added.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::bind_cookie:: -- --ignored --test-threads=1  # RED: 5 failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::bind_cookie:: email_binding::revoke_sessions::  # 9 passed
cargo test -p sub2api-server --test auth_http --offline --locked logout  # 1 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::bind_cookie::  # RED after fixing the fixture: 6 passed, 1 preference misclassification
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::bind_cookie:: email_binding::session_binding:: email_binding::revoke_sessions:: email_binding::identity_start::  # 23 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 116 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 140 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Pending OAuth logout and cookie scopes — P3.22i

References under `backend/internal`: `handler/auth_handler.go:722-742`, `handler/auth_oauth_pending_flow.go:127-169,1480-1531`, `handler/auth_oauth_logout_test.go:15-68`, `handler/auth_linuxdo_oauth.go:1020-1038`, `service/auth_pending_identity_service.go:299-310,327-441`. The mounted method/path count stays at 50/743. No provider callback or external browser session was used.

The first five synthetic PostgreSQL router tests reproduced two 501 responses, only one of 23 required deletion headers, and two valid sessions that were not consumed. The configured panel now decodes the first matching raw-base64url cookies across Cookie headers, including quoted values. Both decoded values must be nonblank even for a legacy row with no browser key. Rust additionally limits each encoded value to 4096 bytes and rejects invalid UTF-8 and NUL. Missing or invalid credentials, browser mismatch, an expired session or completion code, or replay all leave the existing row untouched and do not disclose the lookup result.

The bounded store transaction takes a row lock, rechecks deadlines using a fresh statement timestamp and changes one live row at most. It clears the completion code hash and expiry and removes only `access_token`, `refresh_token`, `expires_in` and `token_type` from an object-valued `completion_response`. Unrelated fields, upstream claims, non-object completion data and other rows survive. Three concurrent consumers produced one winner; a real lock wait observed using `pg_blocking_pids` verified that replacing the browser key prevents the previous browser from consuming the row. A 500 ms lock timeout rolls back the pending operation. As in Go, HTTP logout is best effort: a blocked write still allows local refresh revocation and browser cleanup. The test verifies an unchanged row on timeout and consumption on a later request that explicitly resubmits the pair.

Browsers normally omit cookies scoped to `/api/v1/auth/oauth` on `/api/v1/auth/logout`. Deletions therefore do not depend on incoming cookies. An offline comparison (`GO111MODULE=off`, `GOPROXY=off`, `go run target/p322i-cookie-check.go`) extracted the Go cleanup function and seven helpers from `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, using a recorder and a synthetic secure flag in place of Gin. All 46 direct/Secure reference headers matched the Rust scope order and format. HTTP tests separately checked the 23 exact headers in each mode. Only empty deletion headers are cached. DingTalk and email-provider cookies and `oauth_promo_code` are not in that Go cleanup list; Rust still returns 501 for these after local cleanup. A missing panel cannot claim pending-session revocation. The ignored comparison fixture is not part of the product.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked bind_cookie::oauth_logout:: -- --ignored --test-threads=1  # RED: 5 behavioral failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::bind_cookie::  # 12 passed
cargo test -p sub2api-server --test auth_http --offline --locked logout  # 1 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::bind_cookie:: email_binding::session_binding:: email_binding::revoke_sessions::  # 26 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::bind_cookie::oauth_logout::  # 8 passed after refactoring
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 124 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 140 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo binding authorization start — P3.22j

References under `backend/internal`: `server/routes/auth.go:101-107`, `server/middleware/backend_mode_guard.go:30-93`, `handler/auth_oauth_captcha_start.go:24-50`, `handler/auth_linuxdo_oauth.go:82-154,787-808,988-1010,1158-1269`, `handler/auth_oauth_pending_flow.go:111-127,171-198`, `service/setting_oauth.go:471-558`, `config/config.go:2277-2290` and `pkg/oauth/oauth.go:130-168`. Vue uses the preceding POST and navigates separately (`frontend/src/api/user.ts:141-177`). The sole new method/path is `GET /api/v1/auth/oauth/linuxdo/bind/start`: 51/743 mounted, three focused matches, 48 partial, 692 not mounted. This measures routing, not product completion.

* The initial four assertions reproduced 404 instead of 403, 401 and 302, plus rejection of the loopback config. Backend mode and provider settings now precede cookie handling. The binding-only GET skips the login CAPTCHA as in Go, forces `bind_current_user` and will not select a user by header or query. A password login, 204 cookie handoff and 302 test supplied a second user's bearer on the GET and verified that only the cookie owner was signed. The original refresh still works. Cookie deletion does not revoke an access JWT or guarantee one-time use by an independent client.
* Synthetic PostgreSQL settings supply enablement, client ID, secret presence and callback. There is no YAML/environment credential fallback or public-client mode. The authorization endpoint defaults to Go's LinuxDo HTTPS endpoint, scope `user`, PKCE off. An override accepts numeric loopback only. Callback URLs must be HTTPS or HTTP on numeric loopback, without userinfo or fragments. Client ID and scopes are capped at 512 bytes each, URLs at 2048, emitted Location at 8192, input query at 16384 and promo code at 2048. The server returns an empty 302 with `no-store` and `no-referrer`, not Go's HTML body. No live provider request or browser test.
* The first matching cookie is unquoted, capped at 8192 bytes, query-decoded once, checked as compact JWT and matched to a current active user. Failure expires only the handoff, intentionally avoiding Go's partially issued state before a rejection. No user or pending session is created. Valid starts issue independent 32-byte state and browser randomness and optional fresh S256 PKCE, a base64url-wrapped HMAC binding context, scoped promo handling and pending-session deletion. Unsafe return paths fall back to `/dashboard`; Rust also rejects backslashes and embedded ASCII controls. Tests check path, Secure, HttpOnly, SameSite, max age, signature, state equality, field isolation and verifier challenge.
* A second RED pass caught automatic HEAD triggering a 302, a single escaped handoff being rejected, and a local mock accepting a fixed secret in its query. HEAD now returns 405 without cookies. Mock overrides reject reserved credential and PKCE query fields. The no-database config test is in the normal workspace run. The database cases remain opt-in and serial.
* Offline `GO111MODULE=off GOPROXY=off go run target/p322j-auth-check.go` used extracted baseline Go helpers from `aa5d53fe81509314f371d53e3b3aa6495ac88b00` with synthetic parameters and a minimal config struct. It verified the same default Location template and query override behavior tested against Rust, RFC 7636 S256, safe path cases and a synthetic signing digest checked independently with Python. This was a helper comparison, not a live integration. Callback, pending exchange, browser acceptance and actual identity linking remain open.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked email_binding::linuxdo_start:: -- --ignored --test-threads=1  # RED: 4 behavioral failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::linuxdo_start:: email_binding::identity_start:: email_binding::bind_cookie::  # 24 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::linuxdo_start::  # 7 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 linuxdo_start::head_does_not linuxdo_start::handoff_query_unescape linuxdo_start::loopback_config  # RED: 3 behavioral failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 email_binding::linuxdo_start:: email_binding::bind_cookie:: email_binding::identity_start::  # 30 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 133 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 141 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo callback validation before exchange — P3.22k

`GET /api/v1/auth/oauth/linuxdo/callback` is the only new pattern: 52/743 mounted (three focused matches, 49 partial), 691 unmounted. References: `backend/internal/server/middleware/backend_mode_guard.go:45-74`, `backend/internal/handler/auth_linuxdo_oauth.go:156-226,275-298,810-820,851-866,1032-1062,1088-1100,1249-1269`, `frontend/src/views/auth/LinuxDoCallbackView.vue:352-356,750-785`. This is a pre-exchange check, not a login or binding success.

* Five tests against the actual router initially returned 404 instead of three 302 redirects, 405 for HEAD and 501 at the exchange boundary. The real binding-start response supplies browser cookies and state. Backend mode permits the callback while disabled or incomplete provider settings fail first. A provider denial or missing code/state returns to the fixed local Vue error fragment without clearing the cookies. With parameters present, state must match and both it and the browser key must have the issued 32-byte format. Optional PKCE requires a 43-128 character verifier with the RFC alphabet. Its challenge is not proven until provider exchange. Cookie parsing uses the first match and caps encoded values at 4096 bytes. Binding checks the canonical positive target and HMAC before an exchange and does not downgrade a changed intent to login.
* A valid binding stops explicitly at `501 LINUXDO_EXCHANGE_UNSUPPORTED`. Login remains `501 LINUXDO_LOGIN_UNSUPPORTED`. For both PKCE modes the user row version, linked identity count and pending-session count were unchanged. Browser cookie deletion is not durable replay protection. No browser, live LinuxDo, token request, userinfo call or account adoption was tested.
* Offline `GO111MODULE=off GOPROXY=off go run target/p322k-redirect.go` used `redirectOAuthError`, `redirectWithFragment` and `truncateFragmentValue` extracted from `aa5d53fe81509314f371d53e3b3aa6495ac88b00` with an `httptest` adapter. The six error locations confirmed the extra percent escaping in the fragment, including `missing+code%252Fstate`, and no-store/no-cache headers. A separate deferred test cookie was visible in the mutable header map but absent from the committed recorder result. This adapter is not a live Gin wire test. Rust attaches all five provider deletions and the promo deletion before returning the response after parameter validation, preserving the pending browser cookie. Rust adds no-referrer, uses an empty redirect body and does not allow user-controlled destinations.
* The next RED pass showed that credential-like descriptions were still reflected and malformed codes reached the unsupported exchange branch. Duplicate/oversized state rejection already passed. Rust now recognizes standard OAuth authorization errors, substitutes a generic label otherwise, omits descriptions with controls, matching code/state or common credential markers, and truncates displayed values on a UTF-8 boundary at 512 bytes. This filter is not a general secret detector. Rust limits the query to 16384 bytes, rejects control or replacement characters in the trimmed code and caps it at 4096 bytes. These restrictions are deliberate differences from Go.

Local checks (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked linuxdo_start::callback:: -- --ignored --test-threads=1  # RED: 5 behavioral failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 email_binding::linuxdo_start::callback::  # 5 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 callback::provider_errors_do_not callback::rejected_code callback::duplicate_cookie  # RED: 2 failures, 1 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 email_binding::linuxdo_start:: email_binding::bind_cookie:: email_binding::identity_start::  # 38 passed including 8 callback tests
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 141 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 141 passed outside the opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Bounded LinuxDo token exchange, local mock only — P3.22l

No route change: the routing block is byte-identical to `77f5a5a1b43ff236ea285928b618b903b6c76666` (52/743 mounted). Go reference `backend/internal/handler/auth_linuxdo_oauth.go:226-245,632-690,909-951,1102-1119`. Tests: `rust/server/tests/panel_postgres/linuxdo_exchange.rs`. All provider requests here are synthetic and local. This does not test the real provider, a browser or a completed binding.

* Without `linuxdo_connect.local_token_mock` even a loopback authorization URL results in zero HTTP requests and 501 before exchange. Explicit `client_secret_post`, `client_secret_basic` or `none` requires canonical numeric loopback HTTP, explicit port >=1024, `/authorize` or `/oauth2/authorize`, no query, fragment or userinfo. `/oauth2/token` uses that same origin. Start and callback both require reserved synthetic settings, not deployment credentials. The configured callback must be the numeric loopback HTTP LinuxDo callback path without a query. The client authentication fields use public fixture constants defined in the transport, never database secret bytes. `none` also accepts an empty secret. Codes require a `mock-` prefix. These are testing conventions, not authentication of a real provider.
* The reusable client disables proxying, retries and redirects. Two immediately acquired slots cover request and response processing (503 on saturation); a 500 ms connect bound and 2 s deadline replace the Go 30 s timeout. Cancellation drops the permit. Tests observe both stalled requests at the listener before checking overload, dropping them and completing two new exchanges. Other cases cover stalled headers, a partial body, error statuses, redirect traps, malformed and ambiguous credentials, declared and streaming size limits. The accepted boundary was a 65536-byte response with an 8192-byte token. Provider failures give a fixed Vue fragment, not provider text, credentials or a raw error log.
* A real HTTP listener checked the POST path, client authentication placement, form decoding of special characters, PKCE presence and absence, and lack of forwarded browser cookies. JSON and form replies supply only a validated Bearer token; omitted type defaults to Bearer. Rust rejects duplicate token fields, an error alongside a token, non-Bearer types and unsafe token characters. The collected body and accepted token use zeroizing buffers. No upstream refresh credentials or scope data are persisted. Success stops at `501 LINUXDO_USERINFO_UNSUPPORTED`, leaving user row version, identity count and pending-session count unchanged.
* Offline `GO111MODULE=off GOPROXY=off go run target/p322l-form.go` extracted form construction and the client-auth switch from the baseline, using `http.Request` for Basic auth, plus its `buildBearerAuthorization` helper. Six synthetic form/method/PKCE combinations and four Bearer checks passed. This was a standard-library comparison, not a Go server run. During implementation a non-Send request borrow across await was fixed by consuming the request and dropping its body. The exact-boundary fixture uses explicit padding rather than an out-of-range format width. Neither compilation issue counted as RED.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked exchange::mock_requires  # RED: valid loopback config rejected
cargo test -p sub2api-server --test panel_postgres --offline --locked -- linuxdo_start::callback::exchange::mock_requires linuxdo_start::loopback_config  # 2 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked callback::exchange:: -- --ignored --test-threads=1  # RED: 3 behavioral failures, no token POST
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 exchange::deadline_bounds exchange::two_stalled  # RED: 2 behavioral failures
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 callback::exchange::  # 6 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 email_binding::linuxdo_start:: email_binding::bind_cookie:: email_binding::identity_start::  # 46 passed including 8 exchange cases
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo fmt --all --check  # passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 148 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 142 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo mock userinfo and identity mapping — P3.22m

No new route (`rust/server/src/lib.rs` unchanged from `815553c5b69f800161c4fdaf9fff396292c1db77`, 52/743 mounted). Go baseline: `backend/internal/handler/auth_linuxdo_oauth.go:47,247-274,692-785,868-876,1121-1145`, `backend/internal/service/domain_constants.go:223`, `backend/internal/config/config.go:2282-2290`.

* A separate opt-in, `linuxdo_connect.local_userinfo_mock`, requires a local token mock. There is no independent userinfo URL. The listener saw a POST followed by a GET to `/api/user` with a single Bearer authorization value, JSON accept header and no forwarded cookies, proxy credentials or form fields. Token failure never triggers the GET. Both operations hold one of two permits and share a 2 s deadline. The same reader caps each body at 64 KiB. Declared and streamed oversize, redirect, non-success status, invalid claims and timeouts produce the fixed `userinfo_failed` fragment. Two stalled GETs block a third exchange with 503; after cancellation both slots are reusable.
* Subject priority: `sub`, `id`, `user_id`, `uid`, `user.id`. The first nonblank value must be 1-56 ASCII letters, digits, hyphens or underscores. The synthetic address is `linuxdo-{subject}@linuxdo-connect.invalid`. A different provider email is optional `compat_email` metadata only. A fixture with the same provider contact and different subjects gave distinct addresses. Missing username falls back to `linuxdo_{subject}`. Display name and avatar are untrusted suggestions only; no avatar request was made. An explicit allowlist excludes extra provider data. Valid profiles stop at `501 LINUXDO_PENDING_UNSUPPORTED`. User row version and the identity and pending counts were unchanged. Token-only and disabled behavior stay unchanged.
* Only default Go paths are supported. Rust accepts string or unsigned integer identifiers, not arbitrary scalar coercions. It rejects duplicate known fields, positional arrays, error-bearing profiles and U+0000 in mapped fields. Follow-up RED tests exposed that derived struct deserialization accepted arrays and that strings with NUL cannot be stored in PostgreSQL JSONB. The map-only reader and output checks now reject both. No live provider, browser, pending session creation or account adoption was tested.
* `GO111MODULE=off GOPROXY=off go run target/p322m-profile.go` used baseline `linuxDoParseUserInfo`, `firstNonEmpty`, `isSafeLinuxDoSubject` and `linuxDoSyntheticEmail` with a standard-library JSON dotted-path adapter using `UseNumber` and empty custom paths. Five field mappings, six subject checks and rejection of an invalid higher-priority subject passed. This tests the Go mapping functions, not the full GJSON or HTTP stack.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked userinfo::userinfo_requires  # RED: valid dual opt-in rejected
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 exchange::userinfo::  # config passed; 3 RED: listener saw 3 instead of 6 requests, errors returned 501 rather than 302
cargo test -p sub2api-server --lib --offline --locked linuxdo_exchange::userinfo::tests  # 3 RED: missing identity projection; negative case passed
cargo test -p sub2api-server --test panel_postgres --offline --locked userinfo::slow_profiles -- --ignored --test-threads=1  # RED: no stalled userinfo calls reached listener
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests exchange::userinfo::  # 4 unit + 5 HTTP/config passed
cargo test -p sub2api-server --lib --offline --locked -- userinfo::tests::array_positions userinfo::tests::mapped_strings  # RED: 2 malformed profiles accepted
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding::linuxdo_start:: email_binding::bind_cookie:: email_binding::identity_start::  # 6 unit + 51 HTTP/config passed after fixes and again after Clippy fixture change
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed after using as_chunks in request-pair assertions
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 152 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 149 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo pending issuance in a disposable database — P3.22n

`rust/server/src/lib.rs` unchanged from `3ebbd6de87925a5bd165d7f43dd90d5c22267761`; 52/743 mounted. Baseline `backend/internal/handler/auth_linuxdo_oauth.go:198-204,275-298,1020-1030`, `backend/internal/handler/auth_oauth_pending_flow.go:30-40,143-154,200-209,218-270`, `backend/internal/service/auth_pending_identity_service.go:37,203-239,529-538`. No migration or real provider call.

* `local_pending_fixture` is an in-memory Rust field skipped by Serde. Runtime JSON rejects the field; enabling both JSON mocks alone still stops at 501. The fixture needs explicit local database tests, both mocks and the exact disposable panel DSN. The write transaction checks the database name, role, numeric server address, port, migration count, recovery state and the active undeleted synthetic target. The signed target is checked before provider I/O. This is not permission for a mock provider to write identities in an existing installation.
* `identity_write` holds the target row with a 500 ms lock timeout. A fresh READ COMMITTED statement rejects reuse of a retained target/browser pair, including after logout. Concurrent callbacks had one winner. This stricter fixture guard does not prove provider-code uniqueness or prevent replay with replaced state/browser data or after row removal. A new authorization with a new browser key can succeed. A duplicate session token rolled back without replacing the winner, then another insert succeeded. Unknown commit outcomes cannot issue a cookie. No disconnect during COMMIT was simulated.
* The resulting row contains the synthetic subject address, mapped claims, browser key, validated local redirect (unsafe input falls back to `/dashboard`), completion redirect and optional promo code. Expiry is 15 minutes from the insert statement timestamp. Password, completion and verification fields remain unset. The store rejects extra, nested and missing claim keys; it does not accept a raw upstream profile. The cookie uses a fresh 24-byte random value, lowercase hex in PostgreSQL, raw base64url of the hex text on the wire, a 600 s lifetime, OAuth path, HttpOnly, SameSite=Lax and conditional Secure. The successful response redirects to `/auth/linuxdo/callback` and clears six transient cookies. Errors use `session_error` without disclosing database details. User row version and permanent identity count were unchanged.
* `GO111MODULE=off GOPROXY=off go run target/p322n-go.go` extracted the baseline random-token, codec and cookie functions and TTL constants with an `httptest` writer in place of Gin. Both secure modes matched the cookie checks, hex and encoded lengths and separate expiry constants. This is a helper comparison, not a browser or Go server run. The disposable database had zero pending rows before and after. An aggregate check found 15 older synthetic panel users predating this run; none was removed.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 userinfo::issuance::  # first RED: 4 failures; GREEN: 7 passed after implementation
cargo test -p sub2api-server --offline --locked --test panel_postgres issuance:: -- --include-ignored --test-threads=1  # expanded RED after correcting snapshot tuple labels: 6 failures, pre-existing signature/provider denial passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 issuance::session_token_collision issuance::store_refuses  # collision passed; RED: direct caller could store 3 invalid claim shapes
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 callback::exchange::userinfo::issuance::  # 9 passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo fmt --all --check  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding::linuxdo_start:: email_binding::bind_cookie:: email_binding::identity_start::  # 66 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 160 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Pending OAuth exchange preflight — P3.22o

New `POST /api/v1/auth/oauth/pending/exchange` (53/743 mounted, not a parity percentage). Compared `rust/server/src/lib.rs` with `e8530364969d56b7f5522aac08fdea9a266a3e23` by extracting verbs from each `.route` including chained methods. The only added pattern was this POST. Excluded `/readyz` and the literal DELETE `/api/v1/user/account-bindings/email` already covered by the provider wildcard. The refreshed ledger groups 3 common, 15 auth, 33 user, 1 admin and 1 gateway pattern. The original source audit and its historical counts do not establish runtime parity.

Baseline: `backend/internal/server/routes/auth.go:121-125`, `server/middleware/backend_mode_guard.go:32-91`, `handler/auth_oauth_pending_flow.go:56-59,127-169,273-285,462-475,1898-1951`, `service/auth_pending_identity_service.go:27-33,312-346,422-441`, `frontend/src/api/auth.ts:260-272,665-679`.

* Process-local 20 requests per rolling 60 s per direct peer, before parsing or querying; rate exhaustion returns 429 without clearing cookies. No Redis or trusted forwarded-peer equivalence. Reused the auth body cap (16 KiB, 2 s). Missing, JSON whitespace, null, empty object, unrelated keys and nullable booleans are accepted. Every recognized occurrence is type-checked. Invalid input is a fixed 400 rather than reflecting parser details. A second JSON document is explicitly rejected; oversize gives 413. Neither clears cookies.
* Requires both raw unpadded base64url cookies; first occurrence per name wins, 4096 raw bytes per value, no blank, NUL or invalid UTF-8. Authorization cannot replace them. Missing token precedes missing browser, which precedes lookup. In the shared bounded read-only transaction, PostgreSQL returns only a status: consumed before either expiry, then trimmed browser match, then object shape. Uses database statement time. A blank legacy stored key still requires a nonblank submitted key; stored keys over 4096 bytes are rejected. This does not authorize any later mutation. Invalid sessions clear exactly the two scoped cookies, with conditional Secure. No-store on responses. Valid completion objects stop at 501 with cookies intact, no returned credentials, adoption decision, account mutation or consumption.
* Tests exercised malformed and repeated input, the two body limits, separate peers, cookie order and scope, backend mode, a concurrent row lock and subsequent logout, plus the actual synthetic LinuxDo start/callback pair through two exchanges. The initial test build needed two header API fixes, not counted as RED. The database returned to zero pending rows; the same 15 older fixture users remained. No live provider, browser, schema migration or deployment.
* Offline `GO111MODULE=off GOPROXY=off go run target/p322o.go` extracted baseline decision binding, state validation, completion shape and cookie removal. Substituted a minimal record, sentinel errors, `json.Decoder.Decode` and `httptest` for Ent/Gin. Passed 10 input cases (including the single-decode trailing-document difference), 7 status checks, 2 deletion pairs and 3 payload shapes.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 bind_cookie::pending_exchange::  # RED: five missing route failures (404)
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 issuance::issued_pair_reaches pending_exchange::stalled_body  # RED: both 404
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_exchange:: issuance::issued_pair_reaches  # GREEN: 7 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 pending_exchange::optional_decision pending_exchange::preflight_does_not_wait  # RED: Value silently replaced invalid duplicate (404 vs 400); lock/logout passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 bind_cookie::pending_exchange:: issuance::issued_pair_reaches  # GREEN: 8 passed with map visitor
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo fmt --all --check  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding::linuxdo_start:: email_binding::bind_cookie:: email_binding::identity_start::  # 74 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 168 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo binding suggestion without consumption — P3.22p

Same route as P3.22o (53/743). `rust/server/src/lib.rs` unchanged from `46e5747b03c97ec27c9450f0630118ef5094b76c`. Baseline: `backend/internal/handler/auth_linuxdo_oauth.go:247-298`, `auth_oauth_pending_flow.go:318-367,458-460,1369-1390,1428-1445,1549-1569,1937-2022`; Vue `frontend/src/views/auth/LinuxDoCallbackView.vue:382-431,784-817`. The earlier all-501 boundary now has one read-only success case.

* An empty decision (including nulls) can return `code:0` with `adoption_required:true`, `redirect` and one or both of `suggested_display_name`, `suggested_avatar_url`. Omit empty fields. Prefer the completion redirect, falling back to the stored path if absent. Request fields cannot set the target or redirect. False is an explicit choice. Both accepting and declining require unimplemented state changes and still return 501. Responses keep both cookies and are not cacheable.
* One read-only SQL statement validates session state and projects only bounded candidate strings. No raw metadata, browser key, target id, provider address, promo code or credentials are returned. The four Go token fields are excluded from shape checks and output, not deleted from storage. Mismatched browsers and expired/consumed sessions retain the earlier error order and cookie cleanup. A loopback mock start and callback followed by a first exchange and a decision left the user version, identity count and unconsumed session intact with no adoption decision.
* Narrower than Go: require a nonblank matching stored browser, active undeleted target, canonical LinuxDo provider key, subject and synthetic email consistent with claims. Reject registration/verification state and unrecognized completion keys, including other steps. The PostgreSQL 16 query uses materialized CTEs; size checks on stored JSONB and text representations cap each candidate document at 65536 bytes. Redirect and avatar are limited to 2048 bytes each and display name to 512 bytes before trimming. Reject control characters inside names, nonlocal redirects, encoded paths and dot segments. Vue renders an image, so this subset accepts only simple HTTPS `/user_avatar/` paths on `linux.do` or `cdn.linux.do`, no query, fragments, credentials or ports. No avatar download or browser was run. Nonmatching shapes remain unsupported, not authenticated. Read-only snapshots never authorize later writes.
* `GO111MODULE=off GOPROXY=off go run target/p322p.go` used extracted baseline normalization, suggestion and decision helpers plus the redirect snippet on an in-memory record. Eight suggestion/redirect combinations, token stripping and six decision cases passed. This does not exercise Gin, real OAuth or Vue. The disposable database had zero pending records after regression, with the same 15 older fixture users. No migration or deployment.

Local commands (`SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`):

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 pending_exchange::suggestion:: issuance::issued_pair_reaches  # RED: five 501 instead of 200
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_exchange:: issuance::issued_pair_reaches  # GREEN: 12 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 suggestion::mixed_registration suggestion::suggestion_is_never_cached  # RED: mixed verification state returned 200 instead of 501; expiry/logout passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 bind_cookie::pending_exchange:: issuance::issued_pair_reaches  # GREEN: 14 passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo fmt --all --check  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding::linuxdo_start:: email_binding::bind_cookie:: email_binding::identity_start::  # 80 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 174 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Confirm a LinuxDo fixture binding without profile edits — P3.22q

No route change from `67781596848658b8c50a1e1dfedb11880dc7050f` (53/743, three focused matches and 50 partial). The mock-only exception below supersedes P3.22p's all-decisions-501 boundary. Runtime JSON, a restarted router, an incomplete choice and any request to adopt a profile still cannot bind. No deployment, migration, browser run, live provider, login token, remote image fetch or claim of production equivalence.

* At `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, see `backend/internal/handler/auth_oauth_pending_flow.go:458-460,620-693,836-878,1112-1122,1194-1273,1347-1367,2001-2066`, `backend/internal/service/auth_pending_identity_service.go:349-420`, `auth_oauth_first_bind.go:42-104`, `setting_features.go:410-436`, `setting_parse.go:1288-1312`. False/false is a decision, not a refusal to bind. Vue `frontend/src/views/auth/LinuxDoCallbackView.vue:391-416,572-591,657-679` submits the two flags and treats a successful completion without an access token as a bind. The response retains the bounded suggestion fields and local redirect, clears only the pending pair after commit and sends no credentials. No partial-success response on conflicts.
* `GO111MODULE=off GOPROXY=off go run target/p322q.go` ran extracted Go decision, binding and provider-default merge functions with minimal struct adapters. Both false flags, six intents, two nil guards and three merge cases passed. This is not a Go server or Ent integration test. The Rust tests exercise the router, real loopback mocks and isolated PostgreSQL.
* The mock reserves a slot before issuance and holds at most 64 SHA-256 token digests with short-lived row receipts. Each receipt lasts at most 600 seconds and is removed after binding. Expired slots are reclaimed at issuance. No raw cookie values in the cache. A success is sent only after a confirmed commit. A failed transaction can be retried while the original pair and receipt are valid. No automatic retry on an unknown commit outcome.
* The actual database and active synthetic user are checked inside the write transaction, with a 500 ms lock timeout. Recheck both cookies, target, intent, provider, unconsumed state and deadlines. The receipt pins the database row ids and their PostgreSQL xmin values at callback time. This is a short-lived test guard, not a durable credential version: even an unrelated update may invalidate it. The provider triple's unique index arbitrates competing owners. A rebind preserves metadata, moves the link to the latest decision and never grants twice. The first-bind code now selects email or LinuxDo settings explicitly. The tests distinguish their amounts and cover the disabled switch, balance and concurrency deltas, plus missing subscription rollback. Consumption shares logout's deadline check and credential scrubbing.
* Intentional limits: refuse transfers even from a soft-deleted foreign owner. Refuse pre-existing decisions for the session rather than editing them. Unlike the separate Go exchange operations, identity, decision, grant and consumption commit together or roll back. No submitted target id or subject is trusted. Login, accepting either edit, other pending flows, distributed revocation, signed callback replay across browsers and live provider trust remain open.
* Local PostgreSQL 16.16, 306 migrations, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. After regression: zero pending sessions, adoption decisions and matching synthetic LinuxDo identities; the 15 older fixture users remained untouched by cleanup.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 issuance::confirmation::  # RED: 5 failed, all 501 instead of 200 or 500
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 confirmation::rebind_keeps confirmation::changed_credentials  # RED: rebind 501 vs 200; changed-row rejection passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 issuance::confirmation::  # GREEN: 7 passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 confirmation::full_receipt confirmation::logout_and confirmation::confirmation_lock  # RED: 65 rows at capacity 64, two lock cases passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 issuance::confirmation::  # GREEN: 10 passed with reservation before insertion
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind  # 124 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 184 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo fixture display name adoption — P3.22r

No new route since `0a4e54d6aa5de1e127fe687957e8f4655caf720c`: still 53/743 mounted (three focused matches, 50 partial). This supersedes the name restriction in P3.22q only for an explicit display name choice with `adopt_avatar=false` on the original mock. Normal runtime JSON, login, another router, incomplete choices and avatar adoption remain outside this write path.

* Go baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/handler/auth_oauth_pending_flow.go:495-501,1194-1235,2034-2065` and Vue `frontend/src/views/auth/LinuxDoCallbackView.vue:391-424,657-679`. `GO111MODULE=off GOPROXY=off go run target/p322r.go` exercised the extracted string and name helpers and decision snippet with minimal record adapters. Nine inputs times accept, decline and nil yielded 27 checks, including combining marks, emoji, whitespace and non-string fields. Not an Ent or Go-server run.
* The HTTP body supplies booleans, never a name. The existing fixture receipt, database identity, row version, owner and browser checks still apply. On acceptance the transaction selects at most 512 bytes of stored name and checks the full trimmed string before taking 100 Unicode scalar values (not bytes or grapheme clusters). It retains the untruncated suggestion in the response and claims. The normalized display name goes into both `users.username` and `auth_identities.metadata.display_name`. The avatar row, previous identity avatar URL and unrelated metadata are preserved. No avatar request or login. Runtime JSON cannot issue or complete mock sessions.
* The mock start and callback exercise the actual router and PostgreSQL. A 98-CJK-character prefix followed by e, a combining accent, an emoji and a suffix cuts after the accent. A separate `GET /api/v1/auth/me` with the original login verifies both public names and the old avatar. Failure tests cover foreign ownership, a changed target, control characters, grant rollback, and a name that would grow merged metadata beyond 65536 bytes. The latter can be retried declining edits at exactly 65536 bytes. Racing opposing choices leave one decision and one grant. Earlier 501 checks for name acceptance now exercise unsupported avatar choices, and the new cases assert name acceptance and profile changes directly.
* Local PostgreSQL 16.16 with 306 migrations, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. After regression there were zero pending sessions, adoption decisions and matching synthetic LinuxDo identities, and 15 pre-existing fixture users. No migration, live provider, browser test or deployment.

```text
cargo test -p sub2api-server --test panel_postgres --locked --offline -- --ignored --test-threads=1 confirmation::name::  # RED: 5 failed with 501 vs 200, 401 or 500; unsafe/stale rejection passed
cargo test -p sub2api-server --test panel_postgres --locked --offline -- --ignored --test-threads=1 issuance::confirmation:: issuance::issued_pair_reaches  # GREEN: 17 passed
cargo test -p sub2api-server --test panel_postgres --locked --offline -- --ignored --test-threads=1 confirmation::name::truncate_after confirmation::name::name_overflow  # 2 passed, including HTTP readback and cap
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --test panel_postgres --locked --offline -- --ignored --test-threads=1 issuance::confirmation:: issuance::issued_pair_reaches  # 18 passed after refactoring
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind  # 131 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 191 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo fixture avatar adoption — P3.22s

The parent was `975ff39a2b1a377a7dc6665d45dea3433dc416da`. Route coverage is unchanged at 53/743 (three focused matches and 50 partial). The P3.22r requirement that `adopt_avatar` be false is lifted **only** for a valid stored suggestion issued by the same in-process mock on the disposable panel database. Both booleans are required. Ordinary JSON configuration, non-fixture completion, live exchange and login are unchanged.

* Baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/handler/auth_oauth_pending_flow.go:1124-1128,1194-1269`, `backend/internal/service/user_service.go:272-279,560-579,601-630` and `backend/internal/repository/user_profile_identity_repo.go:766-802`. Vue shows a suggested image and submits two choices (`frontend/src/views/auth/LinuxDoCallbackView.vue:55-69,391-424,657-679`). No browser run. `GO111MODULE=off GOPROXY=off go run target/p322s.go` used extracted Go helpers and selection/metadata statements with minimal adapters (inline branch unused). Four remote references, four invalid/skip cases and 16 choice overlays passed. Not a full Go or Ent run.
* Deliberate differences: Go's general remote validator accepts HTTP and other hosts, and the pending handler can skip a missing or invalid image while continuing. The isolated Rust flow only projects and adopts a bounded HTTPS `user_avatar` path on `linux.do` or `cdn.linux.do` (2048 bytes, ASCII path segments, no query, fragment, port, credentials or dot segments). An explicit request to adopt a missing or unsafe image returns 501 without clearing the existing avatar or consuming the pair. This narrower rule does not change the normal profile URL policy.
* The request cannot supply a URL or target. After the existing user and session locks, the store validates the selected suggestion again. It overlays only chosen metadata keys, checks the 65536-byte merged limit, records both booleans and applies first-bind defaults. The shared avatar upsert then sets `remote_url` with empty key, content type and hash and zero size, before consumption and commit. No image is downloaded. Both `/api/v1/auth/me` and `/api/v1/user/profile` report the URL and LinuxDo source in their respective tests. A lock timeout at the avatar write rolls back the preceding name, identity, decision and grant, including balance and concurrency. Missing subscription rollback, retry, replay, competing choices, foreign ownership, changed rows and exact-limit retry were also exercised.
* Local PostgreSQL 16.16, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Post-test counts: 306 migrations, 15 pre-existing fixture users and two pre-existing avatars, no pending sessions, adoption decisions or matching synthetic LinuxDo identities. No provider calls, migration, deployment or browser acceptance.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 confirmation::avatar::  # RED: four 501 vs 200/500 failures, two rejection cases passed; GREEN: six passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 issuance::confirmation:: issuance::issued_pair_reaches pending_exchange::suggestion::  # 32 passed after adding metadata and ownership cases
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 avatar issuance::confirmation:: pending_exchange::suggestion:: issuance::issued_pair_reaches  # 35 passed after sharing remote fields and aligning grant order
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind  # 139 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 199 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo login initiation via GET and POST — P3.23a

Compared the Axum `.route` registrations with `c6bcd5f29bd5a39c54b1ee75ae70e0ff868aa07c`, including chained verbs. The only additions are GET and POST `/api/v1/auth/oauth/linuxdo/start`. Excluding Rust-only `/readyz` and counting the static email DELETE as part of the existing `{provider}` wildcard gives **55/743** mounted (3 common, 17 auth, 33 user, 1 admin, 1 gateway). Three focused matches, 52 partial, 688 unregistered.

* Baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/server/routes/auth.go:29-32,75-78`, `handler/auth_linuxdo_oauth.go:82-154,787-808,988-1010,1147-1164`, `handler/auth_oauth_captcha_start.go:24-50`, `handler/auth_oauth_pending_flow.go:171-186`, `service/auth_service.go:462-508` and `service/setting_features.go:499-534`. Vue uses query parameters and a separate proof body (`frontend/src/api/auth.ts:35-62`, `LoginView.vue:676-685`, `RegisterView.vue:878-887`). This was not a browser test.
* `GO111MODULE=off GOPROXY=off go run target/p323a.go` used extracted Go functions and minimal config/response adapters. The initial comparison incorrectly expected a trailing carriage return to invalidate a path. Go trims it first. The corrected comparison distinguished trailing whitespace from interior controls. Six intents, seven redirect inputs, eight captcha combinations, two URL encodings and two method responses passed. No complete Go server or network request.
* GET returns 302, POST returns numeric success with only `data.authorize_url` and no Location. HEAD cannot mint cookies. Both use query-only intent, redirect and promo, with the first occurrence winning. The existing same-origin return policy also rejects backslashes and ASCII controls. Login clears old signed binding and pending session cookies, generates fresh state and browser values and optionally uses S256. Explicit bind intent still needs the verified handoff and does not bypass the public action gate. The dedicated binding path forces binding regardless of query intent. Tests send the resulting login cookies to the actual callback: `501 LINUXDO_LOGIN_UNSUPPORTED`, no users, identities or pending sessions created.
* A bounded settings read precedes policy checks. Backend mode denies the start before counting the POST or reading its body. POST counts failed starts too (direct peer, process-local 20/minute, not Redis); GET does not share this limit. The POST body is drained within 16 KiB and two seconds. Go ignores binding errors for this proof; Rust does not rely on any submitted proof. Turnstile alone is not an action gate. Conflicting providers return `503 CAPTCHA_PROVIDER_CONFLICT`; a single active Tencent or Aliyun provider returns `501 CAPTCHA_UNSUPPORTED` instead of attempting external verification. No real captcha, login exchange, browser acceptance, new deployment or migration.
* Disposable PostgreSQL 16.16, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`: after the run, 306 migrations, 15 previous synthetic users, two previous avatar records, no pending sessions, adoption decisions or matching LinuxDo fixture identities.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 linuxdo_start::login::  # RED: six missing-route failures (404 or absent JSON); GREEN: 6 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 linuxdo_start::login::  # RED: 8 passed, oversized POST in backend mode got 413 instead of 403; GREEN: 9 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed after correcting the borrowed cookie type in the refactor
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 linuxdo_start::  # 72 passed, including 10 new login cases and stalled body
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind  # 149 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 209 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Existing LinuxDo identity to pending login (isolated fixture) — P3.23b

Parent `deb688498c9b98f0fc7f1f73053edcda1c60be8c`. No new route or migration. Coverage remains 55/743 mounted (three focused matches, 52 partial). This extends the P3.23a login callback only for the in-process test fixture. Normal JSON, including loopback exchange settings without the private fixture, still stops at `501 LINUXDO_LOGIN_UNSUPPORTED` before login exchange.

* Compared `aa5d53fe81509314f371d53e3b3aa6495ac88b00` Go sources `backend/internal/handler/auth_linuxdo_oauth.go:208-323`, `auth_oauth_pending_flow.go:234-271,521-541,1088-1103` and `backend/internal/service/auth_service.go:28`. `GO111MODULE=off GOPROXY=off go run target/p323b.go` ran nine cases using extracted lookup and active-user helpers and the existing-owner callback branch. In-memory query and handler adapters checked the predicates, status, error and payload, not a running Go service or Ent integration.
* Axum GET start and callback used the local synthetic token and profile server, optional PKCE enabled, and the designated PostgreSQL 16.16 database. Missing or unknown callback intent is not accepted as login. A stale target, invalid state, browser key or verifier cannot trigger the mock. Provider errors are fixed, with no raw details. The case-sensitive identity key is `(linuxdo, linuxdo, subject)`. Missing, deleted or out-of-fixture owners stop at 501, never at email matching or registration. Disabled owners return the Go `USER_NOT_ACTIVE` fragment. As in Go, only the login check trims and case-folds status; the dedicated binding path retains its exact active check.
* Within a single transaction, lock the synthetic user first, then recheck the full identity and owner under lock. Test contention on either row (500 ms lock limit) and removal during a confirmed wait. A second callback from the same browser cannot issue for the same owner or the same LinuxDo subject after a transfer, even after logout. The login receipt pins user, identity and pending versions. It cannot authorize binding. The 15-minute pending row stores local `resolved_email`, distinct synthetic and compatibility addresses in claims, browser key, redirect and optional promo. Only an acknowledged commit gets the ten-minute scoped pending cookie. No change to identity, account, decisions or grants; no login tokens. Pending exchange still returns 501 for matching login, 401 for a browser mismatch or consumed session.
* Opt-in `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`, serial local suites. Before and after: `sub2api_rust_panel_test`, `127.0.0.1:55432`, 306 migrations, 15 prior synthetic users, no pending rows, adoption decisions or matching LinuxDo fixture identity. No real provider, frontend browser run, deployment or production parity claim.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 issuance::existing_login::  # RED: 6 failures (501 instead of 302), 2 guard passes; GREEN: 8 passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 existing_login::a_login_receipt existing_login::a_removed_link existing_login::login_matches  # RED: 2 passed, mixed-case padded active status did not redirect to success
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 issuance::existing_login::  # GREEN: 11 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind  # 160 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 220 passed, including 83 LinuxDo start and callback tests
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Existing LinuxDo login: read-only eligibility and denials — P3.23c

Parent `6db33f9e535bdc0006bc1c1ec626efbe42dc5b23`. No route or schema changes. Still 55/743 mounted (three focused matches, 52 partial). The following applies only to live existing-owner login receipts on the issuing in-process fixture. Completing a login, granting privileges or issuing credentials is not part of the read.

* Go baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/handler/auth_oauth_pending_flow.go:318-367,1392-1445,1896-2066`, `auth_handler.go:102-110,149-157`, `backend/internal/service/user.go:74-80`, `backend/internal/server/middleware/backend_mode_guard.go:73`. The pending route is allowed through backend-mode middleware; the handler rechecks the actual user. `frontend/src/views/auth/LinuxDoCallbackView.vue:784-821` requests exchange before adoption or finalization. No browser run. `GO111MODULE=off GOPROXY=off go run target/p323c.go` ran 27 checks using extracted Go helpers with in-memory settings and identity-query adapters, not a full Go service.
* A single PostgreSQL read-only statement returns one status, not a profile, secret or raw JSON. Consumed, expired and mismatched sessions retain their 401 outcomes. The receipt pins the original redirect-only login row. The current account must exist (404), be exactly active (403), and be an admin if backend mode is enabled (403). A mode setting over 16 KiB fails closed (503). Stale original session, user or identity versions, removal, replacement or reassignment are intentionally stricter than Go: return `404 PENDING_AUTH_SESSION_NOT_FOUND` rather than falling back to another flow. Denials clear only the two pending cookies. A different router has no receipt and performs only the generic checks. Even a positive eligibility result returns `501 PENDING_AUTH_COMPLETION_UNSUPPORTED` and preserves the cookies pending a separate completion transaction.
* Real HTTP router tests with synthetic loopback data include simultaneous choices, backend-mode changes, demotion, padded or disabled status, deletion, identity changes, session edits, completion-code and session expiry, held row locks and concurrent logout. Direct store checks distinguish eligible from unsupported, wrong token and wrong browser. No session consumption by preflight, profile adoption, grants, token issuance or external provider request.
* Opt-in `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Before and after serial PostgreSQL 16.16 suites: `sub2api_rust_panel_test`, `127.0.0.1:55432`, 306 migrations, 15 prior synthetic users and zero pending rows, decisions or matching LinuxDo fixture identities. No deployment.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 existing_login::eligibility::  # RED: 8 failed (seven 501s, one 200 binding prompt); GREEN: 8 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 linuxdo_start::  # 93 passed after refactor, including 10 new eligibility tests
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind  # 170 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 230 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 150 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Existing-owner LinuxDo default completion (disposable fixture) — P3.23d

Parent `921f6934b5a64ce84f5aceaf4b821af3959b4176`. Same 55/743 mounted routes, including 52 partial. No schema changes, production credentials, browser session, deployment or live provider. The `local_login_fixture` switch is programmatic only and requires the previous pending fixture (opt-in environment, both mocks, exact disposable DSN). Existing preflight-only tests still run with that second switch off.

* Baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/handler/auth_oauth_pending_flow.go:1112-1122,1219-1264,1347-1390,1952-1979,2016-2065`, `backend/internal/service/auth_oauth_email_flow.go:492-500` and `frontend/src/views/auth/LinuxDoCallbackView.vue:572-591,784-821`. `GO111MODULE=off GOPROXY=off go run target/p323d.go`: 15 assertions on extracted Go helper bodies and default decision/response snippets using a binding spy and placeholder values, not a full Go server. A matching identity skips the prompt but keeps safe suggestion fields; login does not run LinuxDo first-bind defaults.
* Rust checks the receipt in a read-only preflight and again under row locks. It requires an unchanged, active synthetic user and unchanged provider triple, identity and pending login. It checks both seeded policy settings under shared row locks; missing or oversized values fail closed. User TOTP, explicit profile decisions and unrecognized roles are not handled by this path. Ordinary runtime still does not issue pending logins. A malformed or changed session never supplies token fields.
* During the transaction, the local refresh map reserves a non-rotatable slot against the normal 32/user and 4096/global caps. Signing stays private. Metadata, the linked false/false decision and one-time consumption commit together. Unlike separate upstream operations, failure here rolls all three back. Existing successful-login activity and email backfill run best effort after commit. Revocation, expiry, cancellation and failed writes cannot publish the held pair. Uncertain results are not retried. A lost acknowledgement can mean a consumed session and no response; this does not promise exactly-once delivery across PostgreSQL, HTTP and process memory.
* Tests check authenticated `/auth/me` and refresh, one winner out of two requests, logout while waiting, policy and identity changes under contention, decision conflicts, cancellation blocked at decision insertion, no profile edits or LinuxDo grant, and disabled configuration. A separate single-connection test with a 350 ms operation limit exercises `OutcomeUnknown`, drops the prepared object exactly once and checks subsequent pool use. It forces an operation timeout, not a network loss after COMMIT. The in-memory guard test separately cancels a pending acknowledgement wait.
* Serial local PostgreSQL 16.16 with `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Before/after: `sub2api_rust_panel_test` on `127.0.0.1:55432`, 306 migrations, 15 prior synthetic users, zero pending sessions, decisions and matching LinuxDo fixture identities.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 existing_login::completion::  # RED: 4 failures (501 instead of three 200s and one 503), one guard passed; GREEN: 5 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 existing_login::completion:: held_login::  # 13 passed before refactor
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 existing_login::completion:: refresh::  # 19 passed after atomic reservation refactor
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --include-ignored --test-threads=1 existing_login::completion::  # 11 passed including timeout
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind refresh::  # 190 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 240 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 154 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Existing-owner LinuxDo login profile choices (isolated fixture) — P3.23e

Parent `6985f7e4ffca2f59838bdd2292121cc70d907210`. No route or schema changes. This extends only the programmatic login fixture from P3.23d, not JSON configuration, live OAuth, TOTP or new accounts.

* Baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `backend/internal/handler/auth_oauth_pending_flow.go:56-59,458-460,495-501,620-693,1194-1265,1347-1390,1977-1979,2016-2065`; `frontend/src/views/auth/LinuxDoCallbackView.vue:391-407,664,784-817`. `GO111MODULE=off GOPROXY=off go run target/p323e.go` executed 19 assertions using extracted Go code: all 16 combinations of omitted/null/false/true for two fields on a new decision, Unicode truncation, trimming and suggestions after prompt removal. No full Go server or browser run.
* A fresh login defaults each omitted or null flag independently. Existing conflicting decisions still cause rollback, not Go-style updates. Current-user binding still needs two explicit flags. The database transaction uses only the locked provider claims; login does not run LinuxDo first-bind defaults. Names are capped at 100 Unicode scalars in storage, not in the returned suggestion. Avatar adoption replaces local storage fields with an allowlisted URL reference; no image fetch. A missing requested avatar or an unsafe suggestion returns 501 without saving a partial choice, even if the unsafe suggestion was declined: merged identity metadata can also appear in profile reads. This is deliberately stricter than Go.
* Ten new HTTP/PostgreSQL tests cover all choices, partial and null fields, ignored client profile fields, successful authenticated readback, Unicode, invalid suggestions, contention, rollback and explicit retry. Two different concurrent choices produce one complete decision and one consumed response. Tests share the original local token limits and login checks. Serial PostgreSQL 16.16 on `127.0.0.1:55432`, `sub2api_rust_panel_test`, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Before and after: 306 migrations, 15 prior synthetic users and zero pending rows, decisions or matching LinuxDo fixture identities.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 existing_login::completion::choices::  # RED: eight 501 mismatches, one guard passed; GREEN: 9 passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 choices::invalid_unselected  # RED: 503 instead of 501; GREEN: 1 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 existing_login::completion::choices:: issuance::confirmation::  # 35 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind refresh::  # 200 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 250 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 154 passed outside opt-in suites
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Unlinked LinuxDo account choice (isolated fixture) — P3.23f

Parent `b905939a4b07534aba8176af259aa63f699f1c5b`. Same two partial routes. No migration, additional runtime switch or normal JSON enablement.

* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/handler/auth_linuxdo_oauth.go:325-502`, `auth_oauth_pending_flow.go:353-366,745-754,1549-1570,1940-2015`; `frontend/src/views/auth/LinuxDoCallbackView.vue:448-493`. `GO111MODULE=off GOPROXY=off go run target/p323f.go` ran 29 assertions with the extracted choice construction, normalization, suggestion and token-eligibility logic, using in-memory user/session substitutes. Seven applicable combinations of candidate and two policy flags, plus absent compatibility email. No full Go server or browser run.
* Only `local_pending_fixture` on the disposable loopback database, with an absent provider triple, can issue this choice. Compatibility input is restricted to synthetic `example.invalid` mailboxes, matching `lower(trim(email))` on nondeleted users with a two-row limit. A candidate must be active and have an exact synthetic fixture address. This is intentionally narrower than Go. No candidate and neither flag remains unsupported, not automatic registration. Email verification takes precedence over forced email. The provider address and local suggestion stay distinct.
* The callback serializes by browser even without a user row. Exchange uses one read-only SQL statement to validate the session, browser, deadlines, provider absence, candidate id/version and effective policy. Only the issuing instance can rebuild public fields. A candidate is not proof; neither flag submission nor a stored target can authorize edits, grants, binding, token issuance or consumption. Tests cover the exact Vue fields, normalized ambiguity before and after handoff, concurrent issuance, another instance, changed intent, policy, ownership and account status, invalid suggestions, expiry, logout and replay. No external mail or provider calls.
* Serial PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Before and after: 306 migrations, 15 prior synthetic users, zero pending sessions, decisions or matching LinuxDo fixture identities. Counts below overlap.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 existing_login::unlinked::  # RED: five 501 instead of 302; GREEN: 5 passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 existing_login::  # 50 passed including all 9 unlinked tests
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind refresh::  # 209 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 259 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 154 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Pending OAuth verification: existing synthetic account — P3.23g

Parent `96e83e4a4515feaca3e9cd3fd598afa90176065d`. One new partial pattern, `POST /api/v1/auth/oauth/pending/send-verify-code`. Comparing the Axum method/path sets and excluding `/readyz` and the static DELETE email alias of `{provider}` gives 55 -> 56 of 743. No schema, manifest, runtime configuration or Go/Vue changes.

* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `backend/internal/server/routes/auth.go:127-131`, `backend/internal/handler/auth_oauth_pending_flow.go:81-88,299-316,369-384,565-617,695-721,760-781,1447-1476,1533-1612`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323g.go`: 36 assertions on extracted registration guards, completion merging, normalization, suggestions, raw status and token eligibility, with in-memory session and error substitutes. Both creation reasons, with/without compatibility hint. Not the Go server. `frontend/src/api/auth.ts:247,480-488` types the response, but a form expecting `countdown` is not evidence that a browser handles raw status correctly. No browser run.
* Five requests/minute per direct peer per process. Body limited to 16 KiB/2 seconds; common ASCII email subset, ignored token fields still type-checked, CAPTCHA providers fail closed. Pending continuations do not use the ordinary password registration gate. Only browser cookies identify the pending session. A submitted address must match a unique active synthetic user. Repeated or competing selection cannot retarget a winner; a matching address never proves control. New addresses still stop at 501.
* The disposable fixture locks the original pending row and rechecks the choice, candidate and policies. It changes only the target, resolved address, completion fields and update time. The cached successor pins the new pending row and candidate versions without extending the original lifetime. No mail, verification flags, identity, decision, grant, login, token or consumption. An uncertain commit cannot authorize the original receipt against an updated row. Tests include lock timeout, retry, competing requests, normalized ambiguity, mismatched browser, foreign instance, logout, expiry, stale candidate, unsafe avatar and policy size.
* `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Before and after: PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`, 306 migrations, 15 prior synthetic users, zero pending sessions, adoption decisions or matching LinuxDo identities. Counts overlap.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 unlinked::pending_verify::
# RED: 6 failures (unmounted 404, no pending cookies); GREEN: 6 passed.
# Expanded RED: 9 passed, 1 failed (oversized policy 404 instead of 503); GREEN: 10 passed.
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind refresh::  # 219 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 269 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 154 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Pending OAuth verification: new synthetic mailbox delivery — P3.23h

Parent `e6725ac6ea65f25418c5ee7cb2014a3971f057ee`. Existing partial `POST /api/v1/auth/oauth/pending/send-verify-code`, no router or schema change.

* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/service/auth_oauth_email_flow.go:31-58`, `auth_service.go:1234-1272,1428-1434`, `registration_email_policy.go:49-75`, `email_service.go:328-355`; `backend/internal/handler/auth_oauth_pending_flow.go:593-617`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323h.go` passed 52 assertions on extracted service logic with mock settings, users, mail transport and a two-label domain substitute for public suffix resolution. Not Go HTTP, Redis or real SMTP. No browser or external provider run.
* The additional `#[serde(skip)] local_mail_capture` defaults to None. Tests pin their own `127.0.0.1` listener (port >=1024) and require the disposable pending fixture. SMTP settings cannot change the destination; no authentication or TLS, sender `sender@example.invalid`. Only an unclaimed synthetic address on a live untargeted creation receipt can reach delivery. Reserved domains, blacklist and suffix/domain limits apply independently of the ordinary password registration switch. A newly existing account can still take the raw choice branch without a working mail server.
* After policy reads, recheck the session and candidate, then CAPTCHA. SMTP never holds the transaction. As with Go, sending does not reserve the mailbox; future creation must check ownership and quota again. Reuse the bounded process-local mailbox cache and two send slots, 3-second timeout, 60-second cooldown and 15-minute code lifetime. Failure after issuance retains cooldown but not a usable code. Only SMTP acceptance returns success. No pending write, consumption, grant or token on delivery.
* Local PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Before and after: 306 migrations, 15 prior synthetic users, zero pending sessions, decisions and matching LinuxDo identities. Counts overlap; ten new tests include one ordinary config check and nine opted-in tests.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_verify::mail::
# RED: four unexpected 501s; GREEN: 4 passed with the listener explicitly pinned.
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --include-ignored --test-threads=1 pending_verify::mail::
# Expanded RED: 9 passed, 1 failed (wrong 503 reason when CAPTCHA enabled during a pending-row wait).
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --include-ignored --test-threads=1 pending_verify::  # GREEN: 20 passed including all 10 mail tests
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind refresh:: email_verification:: password_registration  # 233 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 278 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 155 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Pending OAuth create-account admission and account choice — P3.23i

Parent `0b17be2df4c08bf354d2a8e2493c4bfe90706aba`. One new partial route, `POST /api/v1/auth/oauth/pending/create-account`. Compared Axum method/path sets against the parent, excluding `/readyz` and the static email DELETE specialization: 56 to 57 baseline patterns, no removal. No schema changes.

* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/server/routes/auth.go:133-138`, `handler/auth_oauth_pending_flow.go:68-79,369-384,1709-1768`, `handler/auth_handler.go:159-164`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323i.go` passed 32 assertions on the extracted request struct, context check, backend gate and handler prefix. The local harness uses standard JSON and stubs for browser/session lookup, responses, users, choice, CAPTCHA and the boundary before registration. Not Gin validation or an end-to-end Go server. Reviewed `frontend/src/views/auth/LinuxDoCallbackView.vue:680-696`; no browser, external provider or real mail run.
* Axum tests exercise a 10/minute direct-peer budget independent of send-code, a 16 KiB request bound, recognized field types, null strings and six Unicode characters. As with send-code, Rust rejects trailing JSON. Only the two pending cookies and the issuing mock's receipt identify an eligible session. Existing synthetic accounts take the raw choice branch before new-user gates; duplicates conflict. The stored choice is not a verified address, password, invitation, identity or grant. A new synthetic address stops at backend mode, CAPTCHA or 501. No code is consumed.
* Added a deterministic lock-wait regression: enabling CAPTCHA while send-code waits on an existing address must preserve the live session rather than clear cookies. The SQL guard still applies to send-code. Cross-endpoint contention yields one target and one invalid-context reply.
* `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`, disposable PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`: before and after 306 migrations, 15 prior synthetic users, zero pending sessions, decisions and matching LinuxDo identities. Eight new tests. Suites overlap.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_verify::account::  # RED: 7 failures, missing route; GREEN: 7 passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 captcha_change_cannot  # RED: 404 instead of 503; GREEN: 1 passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --include-ignored --test-threads=1 pending_verify::  # 28 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind refresh:: email_verification:: password_registration  # 241 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 286 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 155 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Pending OAuth registration policy and mailbox proof — P3.23j

Parent `a34a8045ea64aa7b5cbd088f62725d16b76e952e`. `POST /api/v1/auth/oauth/pending/create-account` remains partial. No route, schema, frontend or Go changes.

* Baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `backend/internal/service/auth_oauth_email_flow.go:87-128`, `auth_service.go:678-687,1428-1434` and `email_service.go:387-433`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323j.go` passed 35 checks on extracted registration prefix, provider exception, reserved domains, verification and attempt handling with stub settings, cache and success callback. Not Go HTTP, Redis, SMTP or a browser test.
* The LinuxDo fixture needs the explicit capture pin to reach verification. Unlike send-code, creation requires registration enabled. Reserved addresses stop before proof. For a new synthetic address, repeat the session and normalized candidate lookup after policy reads. A missing code is required even for forced third-party email when ordinary verification is off. Only a delivered exact-mailbox code can be held. Five failed guesses exhaust the shared entry, including concurrent requests. A valid final attempt still works.
* Go deletes a correct code on verification; Rust ordinary email consumers also consume once. Pending creation deliberately releases the hold on 501 rather than charging for unimplemented registration. A reservation blocks replacement and competing verification without keeping the cache mutex locked. A cancelled task restores availability, not the original attempt budget or a fresh TTL. No persisted verification, grant, login or account creation. Test transport is numeric loopback only.
* After local reboot, the existing PostgreSQL 16.16 cluster recovered on `127.0.0.1:55432`; confirmed `sub2api_rust_panel_test`, 306 migrations, 15 prior synthetic users and zero pending sessions, decisions or matching LinuxDo identities both before and after. `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Eight new tests (three cache, five opted-in HTTP). Suites overlap.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_verify::mail::proof::  # RED 4 failures (501 vs 400/403), GREEN 4 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 email_verification::mailbox_tests pending_verify::mail::proof::  # 8 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 email_verification:: pending_verify::  # 38 passed after refactor
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: first_bind refresh:: email_verification:: password_registration  # 249 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 291 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 158 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Pending OAuth invitation and address eligibility — P3.23k

Parent `0296f234b3dce4c66f6edcf4c0c0b7d115e293f5`. Only the LinuxDo pending fixture with pinned local mail capture can reach this preflight. No new route, schema or live provider. Go, Vue and LICENSE unchanged.

* Compared baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `backend/internal/service/auth_oauth_email_flow.go:61-82,129-145`, `redeem_code.go:32-48`, `registration_email_alias.go:35-142` and `backend/internal/handler/auth_oauth_pending_flow.go:760-779,1777-1794`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323k.go` passed 47 checks using extracted Go registration prefix, invitation validation, expiry and alias logic. Settings, repository, verification and quota dependencies were stubbed. Not a full server or browser run.
* Four initial HTTP failures (501 instead of 400, 404 or 200), then four passed. OAuth trims the code and checks after mailbox proof; password registration retains its own input and order. Tested required, blank, unknown, wrong-type, used, expired by status or deadline, available and disabled invitations. Rechecked blacklist, suffix and quota after delivery. Exact-owner lookup after duplicate inbox discovery matches Go's 404 `USER_NOT_FOUND` for alias alone. Operational database failures remain unavailable rather than being reported as an invalid invitation.
* Two tests observed a blocked read via PostgreSQL lock metadata in the isolated DB. One committed an exact owner before resuming and got a choice; another cancelled the request while a competitor was denied, then successfully retried preflight to 501. No invitation consumption or new account. PostgreSQL 16.16, numeric loopback port 55432, `sub2api_rust_panel_test`, 306 migrations; before/after: 15 prior synthetic users, zero pending sessions, adoption decisions, matching LinuxDo identities and redeem codes. `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`; suites overlap.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_verify::mail::proof::eligibility::  # RED 4 failed, GREEN 4 passed, expanded 5 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 276 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 296 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 158 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Shared registration transaction step and late policy changes — P3.23l.1

Parent `d853418f4dfc8385a36cff95cdc720bba11f8577`. No new routes, provider authorization, schema or Go/Vue changes. LinuxDo pending creation still stops at 501 after preflight.

* `POST /api/v1/auth/register`: a separate connection held the invitation row and an uncommitted registration switch change. The test observed the actual blocked writer via `pg_blocking_pids` before committing the switch. RED: 200 instead of 503. GREEN: the additional READ COMMITTED statement after the claim detects the changed settings, returns 503 with no credentials, and leaves no user or spent invitation. This narrows the policy race; it does not freeze future settings changes or restore an already consumed ordinary mailbox code.
* The shared store operation stages the mailbox user and invitation; its caller owns commit and rollback. Three savepoint tests inside rollback-only fixture transactions exercised an actual duplicate identity SQL error and second-connection invisibility, stale invitation ID and late application rejection, and cancellation after staging. The provider write in these tests is direct SQL, not a completed LinuxDo flow. The password path retains post-commit work outside this helper.
* Go baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `backend/internal/service/auth_oauth_email_flow.go:274-351,390-410` and `backend/internal/handler/auth_oauth_pending_flow.go:1796-1893`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323l.go` passed 20 checks on extracted finalization, invitation validation, ownership-sensitive restoration and compensation with stub repositories and grant functions. Corrected the harness expectation for a nonpositive user ID: the outer rollback returns `ErrServiceUnavailable`, unlike the inner restoration helper. Go compensates a separately created account; the Rust staging boundary avoids that early commit. Not an assertion that Go has the same late policy check.
* PostgreSQL 16.16, `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. No remaining staged users, fixture identities, redeem codes, pending sessions or decisions, and the initial 15 panel users remained. Test suites overlap.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 registration_closed_during_invitation_wait  # RED 1 failed, GREEN 1 passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 registration::staging_tests::  # 2 passed, expanded 3 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 277 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 297 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 158 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Locked pending creation receipt — P3.23l.2

Parent `324127cabbc43582263b31116c5dcbf15b7c60e7`. No live provider, browser, new route, schema or Go/Vue change. Completion remains unsupported.

* A disposable connection blocked invitation reads. An initial test setup mutated the session too early and blocked four requests on the wrong row. After moving all mutations behind the observed invitation wait, seven assertions failed for the intended reason (501). Now expiry and consumption return 401, a replaced row or newly linked identity returns 404, a competing target returns 400, registration closure returns 403 and enabled but unconfigured CAPTCHA returns 503. The tests check cookies, no grant of credentials or adoption, unspent invitations and reuse of the same proof where appropriate. Preflight is not authorization for a future write.
* The store extracts a validated mock issuer and transaction-borrowing creation guard. Rollback-only tests compose actual fixture issuance, original receipt and browser checks, mailbox staging and single consumption, then verify the user is gone and the session usable again. Additional tests reject foreign browser/token, unsafe projection, policy drift and malformed synthetic addresses at the storage boundary. The staged account still uses the email source. No live LinuxDo signup or HTTP success was attempted.
* `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323l2.go` passed 20 checks on `consumePendingOAuthBrowserSessionTx` extracted from `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `backend/internal/handler/auth_oauth_pending_flow.go:1275-1313`, using stub Ent rows and update operations. Compared error precedence, failed writes, successful scrubbing and replay. Rust also requires the pinned mock receipt and exact browser. Not a Go server test.
* `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`, PostgreSQL 16.16, `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations. No remaining test sessions, matching identities, staged accounts, decisions or redeem codes; 15 pre-existing synthetic users unchanged in count. Suites overlap.

```text
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_verify::mail::proof::eligibility::guard::  # confirmed RED 7 failed, GREEN 7 passed
cargo test -p sub2api-server --offline --locked --test panel_postgres -- --ignored --test-threads=1 pending_verify::  # 44 passed after refactor
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests::  # RED 2 passed, 1 failed (malformed address)
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # GREEN 6 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 284 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 304 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 158 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## LinuxDo signup staging, not a release endpoint — P3.23l.3

Parent `3cec7ade4e9e7a84735f85d97ae3de9e17420cf7`. Seven new rollback-only PostgreSQL tests. The signup composition, alternate source constructor and insert-only identity path are under `cfg(test)`; release builds include the shared registration and adoption refactor, not a way to complete signup. No Go, Vue, schema, route, SMTP or live provider change.

* RED against `stage_account`: both grants incorrectly recorded `email`, a conflicting provider claim was ignored, and an existing adoption decision was not rejected. GREEN: a locked original receipt supplies the mailbox and provider claims, the inserted user supplies the only binding target, the provider triple is insert-only, and selecting a name or avatar only copies the checked suggestion. Tested LinuxDo balance/concurrency (7.75/8), disabled-provider global fallback (1.25/3) despite a separate email grant, and no extra first-bind grant. A same-transaction claim injected after the guard simulates a competing owner; this is not a two-client race measurement. The late-decision case observes the user, spent invitation and identity before savepoint rollback and checks restoration afterwards.
* The next RED exposed accepting admin-only mode after the guard and omitting a required invitation. The fix checks eight switch changes, including three CAPTCHA providers, and snapshots the expected values for the conditional insert and post-claim check. The final RED caught premature activity timestamps on the avatar-only path. That case also checks provider -1/0 fallback and no invitation when disabled. Pending signup leaves login/activity null. Email registration retains its previous timestamps. This stage does not commit, consume a proof, publish credentials, implement all signup effects or prove end-to-end completion.
* Go reference `aa5d53fe81509314f371d53e3b3aa6495ac88b00`: `auth_oauth_email_flow.go:148-183`, `user_repo.go:153-155`, `auth_oauth_pending_flow.go:1165-1273,1835` (override new user, force bind, no first-bind defaults). `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323l3.go` passed 45 checks on extracted `ResolveAuthSourceGrantSettings`, `authSourceSignupSettings` and `mergeProviderDefaultGrantSettings` with stub setting readers. The Go harness includes subscription selection and read errors, not Rust parity for those cases.
* PostgreSQL 16.16, `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations, `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Final check: no staged users, matching fixture identities, pending sessions, adoption decisions or redeem codes. Count of pre-existing panel users remained 15. Suites overlap.

```text
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 signup_tests::  # RED 4 failed, GREEN 4 passed; expanded RED 4 passed / 2 failed, GREEN 6 passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 signup_tests::avatar_only  # RED 1 failed on timestamps
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # GREEN 13 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 284 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 304 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 158 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## Atomic fixture store completion — P3.23l.4

Parent `b17105c42adb98da3eb2f2927c52f62fe9193481`. Ten new opted-in store tests. No HTTP signup success, live provider, external email, schema or Go/Vue change. A placeholder hash and a Drop-counted private reservation stand in for the server's bcrypt, mailbox proof and refresh/token state. Callbacks are trusted internal code, not an authentication proof format.

* RED: composing the previous staging step with `identity_write` left the session unused despite a visible account, invitation claim and adoption. A stale address snapshot and a rejected reservation could commit. The two additional lock tests did not observe a final policy wait. GREEN: the original row is locked, callback preparation is reversible, a fresh settings comparison follows ordered `FOR SHARE` locks, and session consumption and a final readiness check precede COMMIT. Two competing futures produced exactly one held result and one complete account; replay failed. A second connection observed no staged result during a real policy lock wait. Cancellation released the hold and retry succeeded; late registration closure rolled everything back. Absent setting keys are compared but not gap-locked under READ COMMITTED.
* Further RED: an up-to-date snapshot could still describe a denied mailbox, and the caller could publish an owner outside the login fixture namespace. Extracted the existing HTTP blacklist and suffix rules into the store. Require a matching domain capability when the suffix policy needs an exception. The final tests explicitly enable the quota switch while withholding the capability. Confirm the staged user through `lock_user` before preparing credentials. The additional transaction-wrapper regression uses a transaction-local temporary table with a deferred unique violation to fail COMMIT itself: `OutcomeUnknown`, no returned hold, one attempt and no rows visible. This is not a network loss test and does not imply that every unknown outcome rolled back.
* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `backend/internal/handler/auth_oauth_pending_flow.go:1832-1893,1275-1313`. With `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`, `go run target/p323l4.go` passed 30 checks on the extracted transaction tail with stub operations (binding, finalization, consumption, pre-commit hook and commit errors, compensation and successful publication order). The promo stub was corrected to include the user ID before running. `go run target/p323l2.go` passed 20 session checks. Rust stages the user in the same transaction rather than compensating a separate write. No Go server test.
* `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`, PostgreSQL 16.16 at `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations. Serial execution, fixture settings initially absent, only inserted IDs removed. No matching test users, identities, sessions, decisions, invitations or settings remained; the prior 15 panel users remained in count. Suites overlap.

```text
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 completion_tests::  # RED 4 failed; GREEN 6 passed after lock cases
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 completion_tests::cancellation completion_tests::late_policy  # RED 2 failed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 completion_tests::matching completion_tests::unmet completion_tests::fixture_cannot  # RED 3 failed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # GREEN 22 passed; expanded and final 23 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 284 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 304 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 158 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23m.1 — Credential reservations across a real fixture commit

Parent `d0024014e257fdba01f0e6c4a6cda963687568b1`. This is a server-library test adapter, **not** an HTTP success path. The normal build shares final mailbox consumption checks, input parsing and the existing login reservation/signing helper. No deployment, external SMTP, provider call, schema, Go or Vue changes.

* RED: consuming the original hold after a wait accepted both a mismatched alias and an expired proof. Checking only the refresh session copy missed user revocation. Recheck the exact normalized mailbox, delivery, original age and attempts under the cache lock, and look up the live held refresh slot. A failed check releases the reservation without refreshing its lifetime. Publication validates again under lock.
* RED at the unsupported service boundary: zero competing winners and 501 instead of the byte-limit error. The first integration build hit E0507 moving adoption flags from a borrowed input; transfer the creation fields by value and drop the zeroizing password immediately after hashing. GREEN: one winner with a JWT independently verified using the panel key, matching family, user, session binding and version derived from the stored bcrypt hash. The stored hash verifies the untrimmed password; the real refresh cache accepts the published token. 73 bytes fails without spending the proof; 72 succeeds on retry. Email delivery is seeded directly in the test cache; invitation and quota capabilities are absent in these service cases.
* Five serial database tests plus four unit tests. Filling all 4096 slots rejects signup without spending proof or committing, then freeing one allows retry. A second connection locks the registration switch. Observe one private rotating slot, a reserved proof and no committed result before dropping the future or aging the held code by its TTL. Both remove the reservation; only cancellation permits the original proof to retry. The final synchronous callback spends the proof immediately before COMMIT, not on publication. A failure after this point can cost a code. No network-loss simulation or distributed atomicity claim.
* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `backend/internal/handler/auth_oauth_pending_flow.go:68-79,1613-1621,1832-1893`. Offline `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`: `go run target/p323m.go` passed 16 checks with the extracted request type and token writer (stand-ins for Gin and token pair types); `go run target/p323l4.go` passed 30 transaction-tail checks with stub services. Verified duplicate/null scalar and pointer behavior and the raw four-field token payload, not an end-to-end Go server.
* `CARGO_BUILD_JOBS=2 SUB2API_LOCAL_DB_TESTS=1`. Disposable PostgreSQL 16.16, `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations. The service cases require three initially absent settings and remove only their own IDs. After all tests, 15 prior panel users by count, zero matching added users, identities, sessions, decisions, invitations or policy settings. The following suites overlap.

```text
cargo test -p sub2api-server --lib --offline --locked -- signup_final_check  # RED 3 failed; GREEN 3 passed
cargo test -p sub2api-server --lib --offline --locked -- --ignored --test-threads=1 pending_verify::signup::  # RED 2 failed; GREEN 2 passed after ownership fix
cargo test -p sub2api-server --lib --offline --locked -- --include-ignored --test-threads=1 pending_verify::signup:: signup_final_check  # expanded 9 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 23 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 293 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 304 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 162 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23m.2 — Source-specific signup subscriptions and quota snapshots

Parent `9c1f9070175bb14169f3e78644e61533928625dc`. Opted-in fixture store only. The normal password path shares the executor with its own email keys. No HTTP, schema, frontend or Go change.

* RED: absent terms for enabled/disabled LinuxDo, absent global quotas on a malformed override and no final lock on the quota setting. A separate one-slot case observed no post-commit subscription write. GREEN: carry the locked signup snapshot into the two bounded stages, without releasing admission or acquiring a second connection. An independent client held a group row and observed a committed user, invitation, adoption and consumed pending session while the subscription FK check waited. Updating quota settings after that commit did not replace the accepted snapshot. Updating them during pre-commit validation instead rejected the whole signup and allowed a clean retry.
* Seven cases exercise concurrent submissions and replay, repeated group renewal (2 + 3 days), missing group, unrelated email defaults, explicit zero, null inheritance, source-only platform, invalid override layer, disabled switch and empty terms. With a one-slot pool and 1.5 s operation limit, a blocked subscription timed out, the original client was discarded and the quota stage succeeded. Dropping the future during the post-commit wait released the private hold, permit and client. The committed account remained, no grants were replayed. These are best-effort stages, not guaranteed eventual delivery.
* Baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`, `go run target/p323m2.go`: 80 assertions across eight enabled/empty/malformed combinations. Extracted `auth_service.go:909-982`, `setting_features.go:410-436,1117-1137,1203-1231`, `setting_parse.go:1288-1312`, key function and Go data types; stub settings repository, three representative platforms and no Go server. Unlike the Go handler's finalization inside the pending transaction, Rust performs optional grants only after account commit to avoid granting before session consumption is confirmed.
* `SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`, serial PostgreSQL 16.16 on `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations. Cleanup check: four existing groups, 15 panel users by count, no synthetic grant groups, matching identities, pending sessions, decisions, invitations, subscriptions or quota rows. The full panel run changed the settings fingerprint including IDs. Isolated rerun of the seven grant tests preserved IDs, keys, values and timestamps. Running just the existing `invitations::validation_is_read_only_and_uses_the_go_status_contract` (1 passed) reproduced changed IDs with unchanged keys, values and timestamps: `invitations.rs::finish` deletes/reinserts the email settings. No manual ID reset. Suites overlap.

```text
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 completion_tests::grants::  # RED 4 failed; GREEN 5 passed; expanded 7 passed; isolated cleanup 7 passed
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 completion_tests::grants::one_slot  # RED 1 failed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 30 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 293 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 304 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 invitations::validation_is_read_only_and_uses_the_go_status_contract  # 1 passed; cleanup comparison
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 162 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23m.3 — Referral, original pending promo and login activity

Parent `4081dec3c56165a536c1d53318013f136edec11c`. Eight serial server-library cases using a generated inviter and two distinct promo rows, a seeded mailbox and the actual disposable signup transaction. No change to HTTP activation, database schema, Go or Vue. Suites overlap.

* RED: four registrations completed without an affiliate profile, referral, credit or login backfill. Two more did not wait on the promo row. The stale pending-row case already passed with the previous version guard. First integration build required explicitly discarding the new private promo field in the public choice destructuring (E0027), not a behavioral failure. GREEN: seven cases, then eight with the no-original case and explicit checks for unchanged balance, total recharged and absent usages.
* The server reads only the form referral. The locked, version-checked pending row yields at most 2048 bytes of promo text; no public projection or post-commit reload. With two concurrent submissions, exactly one publishes, counts one referral and credits 2.75 to the initial 1.25. Missing, disabled or exhausted promos never fall back to a form replacement. A failed inviter counter increment rolls back the link without preventing credit or login. During the forced promo lock wait a separate connection sees the committed signup and referral, not login activity; the refresh slot is still private. Disabling the locked code prevents credit but allows login. Cancellation leaves the earlier commits and discards the hold. Confirmed login records both activity fields and an email identity with `auth_service_login_backfill`, not a duplicate first-bind grant.
* Go baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`. Offline `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`: `go run target/p323m3.go` passed 63 checks on the extracted pending value readers, `bindOAuthAffiliate`, promo switch/application and `RecordSuccessfulLogin` with stub repositories. `go run target/p323l4.go` passed 30 transaction-tail checks. No Go server. Rust keeps the existing password path's requirement of confirmed profile initialization before attempting referral binding. Go can still call binding after initialization fails. Rust optional effects are separate bounded stages after signup commit, not a second attempt at registration.
* `CARGO_BUILD_JOBS=2 SUB2API_LOCAL_DB_TESTS=1`, PostgreSQL 16.16, `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations. Post-suite counts: 15 panel users, one pre-existing identity by count; zero affiliate profiles, promo codes/usages, pending sessions, decisions, invitation rows, subscriptions, platform quotas or six temporary settings.

```text
cargo test -p sub2api-server --lib --offline --locked -- --ignored --test-threads=1 signup::tests::rewards::  # RED 4 failed; GREEN 7 passed; expanded 8 passed
cargo test -p sub2api-server --lib --offline --locked -- --ignored --test-threads=1 rewards::changed_pending rewards::locked_promo rewards::cancellation_during  # RED 2 failed, 1 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 30 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 301 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 304 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 162 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23n — Synthetic pending signup via HTTP

Parent `6e3ecce8ef515a31f1c01a44ad21713ae9abc174`. Axum router requests, existing loopback mock callback, six-digit delivery to a pinned loopback SMTP capture, actual bcrypt, signed access and process-local refresh, disposable PostgreSQL only. No JSON activation, real provider, outbound mail, browser verification or deployment. No new route.

* RED: the route returned 501 instead of a raw 200. With the default-off opt-in declared, the six-case run also exposed missing config dependencies, no concurrent winner and 501 instead of 400 for a 75-byte password. GREEN: six passed. The four-field response had no envelope or redirect, both sensitive pending cookies were expired, replay returned 401 consumed, `/auth/me` identified the new owner and `/auth/refresh` rotated the token. The submitted target ID was not trusted. The disabled path preserved both codes. Parallel submissions yielded one pair, without requiring a specific loser status during a live proof reservation.
* Second RED: held `registration_enabled` for update, observed the actual blocking PID during final validation, closed registration and released the lock. The transaction rolled back and the original codes worked after reopening, but HTTP reported 503 instead of 403. A confirmed settings/credential rejection now rechecks registration availability without retrying a write. Unknown commit outcomes stay unavailable. A capture-only address with a valid code and overlong password stayed at 501. Expanded GREEN: eight. Pending receipt removal and cookie expiry are on successful delivery; cancellation after commit can still leave an account without a published pair. Proof consumption remains the last synchronous precommit decision, not distributed atomicity.
* Baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`. `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`, `go run target/p323n.go` passed 18 status/shape/value assertions on the extracted `writeOAuthTokenPairResponse` with a capture context (`auth_oauth_pending_flow.go:1613-1620`); `go run target/p323l4.go` passed 30 transaction-tail checks. No Go server.
* `SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`, serial PostgreSQL 16.16 at `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations. Counts restored: 15 panel users and one existing identity; no pending rows, decisions, invitations, affiliate profiles, promos/usages, subscriptions, quotas or five checked temporary settings. Suites overlap.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 signup_http::  # initial RED 1 failed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 signup_http::  # RED 4 failed/2 passed; GREEN 6 passed; expanded GREEN 8 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 signup_http::final_wait signup_http::capture_only  # RED 1 failed/1 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 30 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 309 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 311 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 163 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23o.1 — Bind-login request and browser preflight

Parent `fcca12ede90e411bea7b47cc75fe94be8aa90890`. The sole added Axum method/path is `POST /api/v1/auth/oauth/pending/bind-login` (57 to 58; exclude Rust-only readiness and the static DELETE email disambiguation). No schema, Go or frontend change. No binding or authenticated completion claimed.

* RED: the unmounted route returned 404 instead of 400, 401 or 501. The missing-cookie case initially failed decoding the empty fallback body; an explicit no-store assertion independently failed before implementation. GREEN: all five HTTP cases passed, then eight tests including the parser, panel-off and direct-peer cases. Request validation precedes cookie cleanup. Invalid fields return a generic 400, not echoed secrets. Within the 16 KiB / 2 s body limit, an existing password need only be nonempty. Nullable decision fields are type-checked, not persisted. The separate 10/minute bucket counts bad requests, ignores forwarding headers and port changes and leaves another direct peer and the creation bucket independent.
* Checked absent and wrong cookies, body tokens, consumed/expiry precedence including the completion deadline, target preservation, missing completion payload and logout replay. The browser-only SQL branch stops before intent, target or JSON checks. A valid session yields 501; it is not a grant to read account credentials. No password verification, backend-mode decision, TOTP, activity, adoption, first-bind grant, token or session mutation. The local limiter is not distributed. Rust rejects trailing JSON and uses bounded common email validation, not full Gin validator parity.
* Offline Go baseline `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`, `go run target/p323o1.go`: 153 assertions. Extracted the request type and `readPendingOAuthBrowserSession` from `auth_oauth_pending_flow.go`, `GetBrowserSession` and `validatePendingSessionState` from `auth_pending_identity_service.go`. Stub cookie reads/clears and repository; standard JSON decoding, not a Gin server. Reviewed `routes/auth.go:139-143` and `LinuxDoCallbackView.vue:708-721`; no live provider or browser test.
* `SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`, serial PostgreSQL 16.16 at `127.0.0.1:55432`, `sub2api_rust_panel_test`, 306 migrations. Counts restored: 15 panel users and one existing identity; no pending sessions, decisions, invitations, affiliate profiles, promos/usages, subscriptions, quotas or five checked temporary settings. Suites overlap.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 pending_verify::bind_login::  # RED 5 failed; GREEN 5 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 pending_verify::bind_login::both_browser  # RED missing no-store
cargo test -p sub2api-server --lib --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 pending_verify::bind_login:: pending_bind_login::  # 8 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 30 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_bind_login:: pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 317 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 317 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 165 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23o.2 — Read-only bind-login password checks

Parent `79e8b5e8300714f61da427e592fb2ad93ac5a582`. Same route count. The test-only switch requires the login and pending fixtures and cannot be set via JSON. A foreign mock or nonsynthetic request cannot enter credential lookup. The original choice stamp supplies the target, never a body parameter. No challenge, adoption, first-bind reward, activity, consumption or credential publication. Runtime remains 501 for a valid browser. No live provider, email or browser test.

* RED after fixing a test constant scope (compile error not counted): 6 failed, 1 passed. Expected 401/403, got 501, and the login-fixture prerequisite was missing. Then 7 passed. The next 4 cases isolated one more mismatch: invalid bcrypt encoding returned 503 instead of 401. Keep normalized ambiguity and worker resource failures unavailable. Final 11 passed.
* Both a compatibility choice and a subsequent email choice were checked. Verified case-folded input, a short password with surrounding spaces, disabled before wrong password, soft deletion, conflict before admin-only mode and noncompletion even for a TOTP-enabled admin. Compared pending and user row versions, decision/identity/grant counts. The fixture requires a canonical stored address and pins the candidate version more strictly than the Go handler. Worker limits still apply. A repeatable-read lookup blocked on `user_allowed_groups` allowed controlled concurrent consumption, password replacement or another binding before the old snapshot returned. All three invalidated the old result. This does not close the race to a future write; lock and revalidate in that transaction.
* `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`, `go run target/p323o2.go`: 481 offline branch assertions from `aa5d53fe81509314f371d53e3b3aa6495ac88b00`. Extracted `ValidatePasswordCredentials`, `CheckPassword`, `IsActive`, `IsAdmin`, `ensureBackendModeAllowsUser` and `auth_oauth_pending_flow.go:1640-1652`. Stubbed repository, comparison, settings and HTTP error plumbing; not a Go bcrypt or Gin integration test. Rust router tests used real bounded bcrypt and PostgreSQL 16.16, `127.0.0.1:55432/sub2api_rust_panel_test`, 306 migrations. Post-suite counts restored (15 panel users, one pre-existing identity, zero pending, decisions, affiliate profiles, promos/usages, redeems, subscriptions, quotas and five checked temporary settings).

`SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`; suites overlap.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 bind_login::credentials::  # RED 6 failed, 1 passed; GREEN 7; final 11 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 bind_login::credentials::concurrent bind_login::credentials::malformed  # RED 1 failed, 3 passed; included above after fix
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 30 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_bind_login:: pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 328 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 327 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 166 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23o.3 — Bind-login transaction guards

Parent `00eb71ce4cbaf1cac943868156965066e753db88`. No schema or route change. Password verification finishes before transaction admission. This is a lock-only dry run on an issuing mock's synthetic choice. No transfer of authority, binding, second-factor challenge, consumption, activity or token issuance. Valid requests still stop at 501.

* RED: eight HTTP tests finished without waiting on the protected row. GREEN: eight passed with actual pending, user or settings row waits detected via `pg_blocking_pids`. Replaced password, disabled account, consumption, changed target, admin-only mode, new subject owner and duplicate normalized email all invalidate the earlier result. Holding the settings lock past the 500 ms lock timeout returned 503; a new explicit request reached 501 after release. No automatic retry. A second RED found that an already disabled input snapshot passed after reactivation. Requiring active status in both snapshots fixed it. Transaction tests cover the TOTP and role branches, browser mismatch, missing settings, and rollback of a test-only consumption under a savepoint.
* Use the account-selection order (pending then user) for choices. Existing-owner login and signed current-user binding use distinct receipt kinds. Lock login settings in key order. A fresh READ COMMITTED statement after the last wait detects changes invisible in pre-wait snapshots. It does not lock absent rows. Any future write must run inside this guard's transaction and enforce uniqueness and final checks there. An enrolled account cannot reach the single-factor branch, even if the global TOTP flag is off; this is intentionally stricter than Go.
* Compared Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `auth_oauth_pending_flow.go:1130-1192,1640-1699`. Go can reuse a transaction or open one for binding and consumes separately. Re-ran `go run target/p323o1.go` (153 browser/JSON assertions) and `go run target/p323o2.go` (481 credential/target/mode assertions) with `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`. Same stub boundaries as above, not evidence of Go locking behavior. No external provider or browser tests.
* `SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`, PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`, 306 migrations. Counts returned to 15 panel users, one identity and zero pending sessions, decisions, subscriptions, quotas, redeems, affiliate profiles, promos/usages and five checked temporary settings. Suites overlap.

```text
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 bind_login::credentials::guards::  # RED 8 failed; GREEN 8 passed
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 creation_tests::guard_tests::  # RED 1 failed, 3 passed; GREEN 4 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 pending_verify::bind_login::  # 26 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 34 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_bind_login:: pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 336 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 335 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 166 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23o.4 — Insert-only identity and adoption rehearsal

Parent `bb7f0b6151a1509b9d63a1a62473be30b70bcfd8`. The previous lock-only check now stages changes for an eligible synthetic choice behind the same JSON-inaccessible opt-in. The HTTP fixture uses a savepoint before locking. Success rolls back and releases it before the outer commit; errors propagate to the existing transaction rollback. Sequence increments do not roll back. Neither path commits a binding, records login, consumes the session, issues a challenge or publishes credentials. No changes to Go, Vue, schema or route counts.

* RED: 4 of 5 store cases failed on the lock-only path: neither choice shape created an identity, a pre-existing decision did not conflict, and a requested missing avatar was not rejected. A parser test observed `(false,false)` instead of `(true,false)` and the HTTP test never reached the decision table. A shell argument error was not counted as RED. All three corrected commands passed after implementation.
* Inspected the staged identity, decision, metadata, 100-scalar Unicode name and avatar reference before rollback for four combinations on each of targeted and untargeted sessions. Checked the absence of grants and login activity. Enrolled and admin-only cases stop before edits. A decision conflict occurs after identity and nickname writes; rolling back removes both. A claimant inserted after the guard, including a same-user or deleted owner, is never merged or transferred. Actual router tests wait for a blocked decision write, then release or trigger the 500 ms lock timeout. Both permit fresh requests with unchanged pending and user row versions and identity/decision counts.
* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `auth_oauth_pending_flow.go:669-693,836-878,1165-1273`. Offline `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323o4.go`: 434 assertions using extracted request, adoption mapping, string trimming, name normalization and metadata overlay. Valid avatar assumed, no network, Ent or Gin. Rust intentionally rejects missing requested suggestions, disallowed avatars and prior decisions and never reassigns even a deleted owner's identity. First-bind rewards are not yet part of this preview.
* `SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`, PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`, 306 migrations. Afterward 15 panel users, one existing identity, zero pending sessions, decisions, subscriptions, quotas, redeems, affiliate profiles, promos/usages and five checked temporary settings. Suites overlap.

```text
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 guard_tests::adoption_tests::  # RED 4 failed, 1 passed; GREEN 5; final 6 passed
cargo test -p sub2api-server --lib --offline --locked -- new_choice_preserves  # RED 1 failed; GREEN 1 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 new_choice_preserves adoption_preview_rolls  # RED 1 failed; GREEN 1 passed
cargo test -p sub2api-server --lib --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 pending_verify::bind_login:: pending_bind_login::  # 30 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 40 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_bind_login:: pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 339 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 337 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 167 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23o.5 — Rollback-only first-bind grants and final checks

Parent `3244bcdd8c0178f1f6f86cf7f018ff2da59e6261`. Same mounted routes and opt-in boundary. No committed binding, subscription, grant, challenge, consumption or credential publication. PostgreSQL sequences can advance during preview. No live provider or browser tests.

* RED: enabled and fallback balances, concurrency and subscriptions were unchanged; a missing second group did not fail. GREEN: 4.50 + 2.25, 7 + 3 and a two-day term extended by three days, with a single provider claim. Disabled or previously claimed plans ignore even invalid terms. The failing second group test observes the staged identity, name, decision, claim, amounts and first term **before** avatar application, then verifies their rollback. Global fallback is distinct from email and signup defaults.
* RED: a changed amount, normalized duplicate and changed email policy went undetected while a real request waited for the claim write. Three further tests caught stale expiry, changed subject and detached decision after staging. GREEN: compare the exact seven grant inputs (including absent keys) under ordered share locks and a fresh statement. Use the staged link, not the pre-insert unlinked query or old user xmin. Verify the pending version, deadline, choice flags, normalized uniqueness and identity-to-decision ownership. Absent keys and absent email rows are not locked against later inserts. A future completion still needs final checks at consumption.
* Go `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `auth_oauth_first_bind.go:16-104`, `auth_oauth_pending_flow.go:1260-1270`. Offline `GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run target/p323o5.go`: 248 assertions from the extracted internal grant function with a stubbed settings resolver, Ent client, result and subscription assigner. Checked order, additive calls, claim key, prior grants, notes and early exits. Database behavior and rollback were tested separately in Rust.
* `SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`, PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`, 306 migrations. Same settings key/value/timestamp digest over 35 rows before and after the full gates. 15 panel users, one identity, zero grants, pending sessions, decisions, subscriptions, quotas, redeems, affiliate profiles, promos/usages and five temporary settings. Suites overlap.

```text
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 adoption_tests::rewards::  # RED 3 failed, 2 passed; GREEN 5 passed before adding tail cases
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1 credentials::reward_waits::  # RED 3 failed, 2 passed; GREEN 5 passed
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 after_subscription_invalidates  # RED 3 failed; GREEN 3 passed
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 48 passed
cargo test -p sub2api-server --lib --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 pending_verify::bind_login:: pending_bind_login::  # 35 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_bind_login:: pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 344 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 342 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 167 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```

## P3.23o.6 — Atomic bind-login fixture completion (store only)

Parent `2c3cd140e59f1363cbcb4e2cf2e78c9489b2ab21`. A separate opt-in disposable store operation can commit. Only the test harness invokes it. The HTTP route still uses rollback-only preview. The caller is responsible for password verification before DB admission. Tests use a synthetic identity and a Drop counter, not live credentials. No login activity, provider calls, browser or production acceptance.

* RED 1: forwarding to preview gave neither concurrent submitter a result for either choice shape, never reached preparation or pending consumption and failed the readiness and cancellation assertions. GREEN: both selected and untargeted choices have exactly one winner. The reservation sees the edited profile and locked binding flag. Preparation failure and a false readiness check roll back. A separate connection observes no partial state during a real pending-write lock wait. Cancelling before consumption drops the private hold; an explicit subsequent submission can succeed.
* RED 2: holding the row lock did not prevent a wait for the relation write lock. Changing verification policy or inserting a normalized duplicate during the wait incorrectly committed all edits. GREEN: acquire the UPDATE-equivalent ROW EXCLUSIVE relation lock before the final READ COMMITTED checks. Those changes and a changed grant amount now discard the hold and restore the original pending version, user and claims. Also covered disabled session binding, stale password, TOTP and admin gates. This is not serializable isolation: absent rows are not locked against later insertion. A lost commit acknowledgement remains an unknown outcome, never a reason to replay.
* Reference `aa5d53fe81509314f371d53e3b3aa6495ac88b00`, `auth_oauth_pending_flow.go:1640-1698`: verified order of password, policy, decision, TOTP, binding, successful login, pair generation, consumption and response in source. Go consumes separately; this Rust fixture deliberately commits binding and consumption together. Offline adjacent comparisons (`GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local`, `go run target/p323o2.go`, `go run target/p323o4.go`, `go run target/p323o5.go`) passed 481, 434 and 248 assertions. These are not Go end-to-end transaction tests.
* `SUB2API_LOCAL_DB_TESTS=1 CARGO_BUILD_JOBS=2`, PostgreSQL 16.16 `127.0.0.1:55432/sub2api_rust_panel_test`, 306 migrations. Before and after: identical settings key/value/timestamp digest across 35 rows, 15 panel users, one identity and zero pending sessions, decisions, grants and subscriptions. Tests overlap.

```text
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 completion_tests::bind_completion::  # RED 5 failed; GREEN 5; expanded 9; final 11 passed
cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 bind_completion::last_wait  # RED 2 failed; GREEN 2; third case included in final suite
cargo fmt --all --check  # passed
cargo clippy --workspace --all-targets --offline --locked -- -D warnings  # passed
cargo test -p sub2api-store --offline --locked --lib -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::  # 59 passed
cargo test -p sub2api-server --lib --test panel_postgres --offline --locked -- --include-ignored --test-threads=1 pending_verify::bind_login:: pending_bind_login::  # 35 passed
cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 pending_bind_login:: pending_verify::signup:: linuxdo_exchange::userinfo::tests email_binding:: invitations:: first_bind refresh:: email_verification:: password_registration  # 344 passed
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1  # 342 passed
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1  # 4 passed
cargo test --workspace --offline --locked -q  # 167 passed
cargo build --release --offline --locked -p sub2api-server  # passed
```


## M2 integrated development checks (not final module acceptance)

Synthetic PostgreSQL and router tests only. `SUB2API_LOCAL_DB_TESTS=1`, `CARGO_BUILD_JOBS=2`. Original Go sources and Vue remain unchanged. The statements below describe the local working tree, not a release or deployed service.

- Red baseline: `cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1` with the relevant filters before registration. `credentials::bind_http::` failed 5/6 (expected 200 vs rollback-only 501 and missing opt-in dependency). `self_announcements:: self_monitors:: self_subscriptions::` failed 4/4 before mounting; `self_notice:: self_passkeys:: self_affiliate:: self_channels:: self_redeem:: own_subscriptions` failed 6/6 in the then-registered tests. `self_affiliate:: self_channels:: announcements_scope` failed 4/4. `self_channels:: self_recovery::` failed 2/2, `self_mcp::` failed 1/1, `self_legacy::` failed 2/2, `pending_bind_totp_ self_external::` failed 4/4. These groups overlap. No missing-import failures counted.
- Regression checks exposed unpinned local notification delivery, public-IP accounting missing or charging nonpublic peers, and the second-factor insert rejecting a verified owner (400 instead of 200). Fixed by requiring an application-owned SMTP capture, distinct normalized public-IP buckets and explicit locked second-factor identity insertion. OTP continuation uses a new narrowly scoped proof instead of expecting OAuth-path cookies on the login URL. This was exercised through the router, not a live browser.
- `cargo test -p sub2api-server --offline --locked --lib --test panel_postgres -- --include-ignored --test-threads=1 self_ pending_verify:: pending_bind_login:: panel_rate_limit:: totp_login:: email_verification:: totp_login_requires`: 29 library and 118 HTTP/integration tests passed. Includes independent opt-ins, account ownership, duplicate and rollback behavior, refresh rotation, single-use recovery and capped frozen affiliate credit.
- `cargo test -p sub2api-store --lib --offline --locked -- --ignored --test-threads=1 creation_tests:: registration::staging_tests::`: 59 passed. `cargo clippy -p sub2api-store -p sub2api-server --all-targets --offline --locked --message-format=short -- -D warnings` passed. These are module-development checks only; do not infer workspace, release, live-provider or production acceptance.
