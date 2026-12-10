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

No real browser login/refresh/logout/profile integration, Redis rate limiting or
atomic refresh rotation, captcha, MFA/passkeys/OAuth, install/startup migration
wiring, remote DB TLS policy, avatar/identity-summary service, admin/user APIs,
provider scheduling/conversion, media/payment/MCP/plugin/background-job parity,
usage-log durability/settlement recovery or unchanged-Vue end-to-end acceptance
is claimed here. Large-field, group-cardinality, bcrypt-cost and legacy
noncanonical parser refusals are documented resource policies, not proof of
accepting every existing database. No whole-stack CPU/RSS/latency gain has been
measured.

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

Known unsupported: refresh/login/logout/registration/captcha/MFA/OAuth,
Redis-backed panel rate limiting (an enabled limiter causes an explicit 503,
never silent allowance), last-active touch writes, and admin endpoints. No
production database or deployment is claimed; the database URL is limited to a
numeric loopback host by the tested store policy. The Vue project itself was
not edited.
