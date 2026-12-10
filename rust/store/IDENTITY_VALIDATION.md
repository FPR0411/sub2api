# Identity READ foundation validation

Validated locally on 2026-12-10 (Asia/Shanghai). This is a repository foundation for the complete Rust replacement, not an HTTP/authentication implementation or a claim of production parity.

## Public API

```rust
use sub2api_store::{LocalStore, identity::{Identity, IdentityError}};

// Methods on the existing LocalStore (same shared pool/admission limits):
// async fn identity_by_id(&self, id: i64) -> Result<Identity, IdentityError>
// async fn identity_by_email(&self, email: &str) -> Result<Identity, IdentityError>
```

`IdentityError` distinguishes `Missing`, `Ambiguous`, `InvalidInput`, `DataLimit`, `Timeout`, and `Store(StoreError)`. A future service/HTTP adapter must map `Ambiguous`, data/resource failures and database failures to service-unavailable errors, not missing-user responses or successful empty/default identities. Disabled users are returned intact so the authentication service can apply status policy.

`Identity` retains all persistent fields declared by `backend/ent/schema/user.go`: original email, password hash, role/status, exact `balance`/`frozen_balance` decimal text, concurrency, username/notes, encrypted TOTP material/flags/time, signup source, last-login/last-active/created/updated/deleted times, public-group restriction, notification settings, exact nullable notification threshold/total recharged and RPM limit. Monetary values use PostgreSQL numeric-to-text conversion, never `f64`. Timestamps use `std::time::SystemTime`, preserving PostgreSQL microsecond precision. Notification extra emails remain the original bounded persistent JSON text; this repository does not lossy-reconstruct or serialize a public DTO.

`password_hash` and optional `totp_secret_encrypted` are `SecretString`: explicit `.expose_secret()` access, redacted `Debug`, no serialization implementation. `Identity` also has no serialization implementation, and its `Debug` exposes only the ID. Callers must construct a separate allowlisted DTO rather than serialize or log authentication material.

## Authoritative compatibility references

The unchanged Go/backend sources were read, not edited:

- `backend/internal/repository/user_repo.go`: `GetByID` (180-195), `GetByEmail` (214-239), email predicate/normalization (1393-1409), direct sorted relationship loading (1529-1550).
- `backend/ent/schema/user.go`: persistent fields, types and soft-delete/time mixins.
- `backend/ent/schema/user_allowed_group.go`: junction table and composite key, without a soft-delete filter.
- `backend/internal/repository/api_key_repo.go`: `userEntityToService` (932-967).
- `backend/internal/service/user.go`: persistent versus derived fields and disabled/status policy.
- `backend/internal/service/auth_service.go`: `resolvedTokenVersion` (1959-1970) derives an email/password fingerprint; the comment at 1930 explicitly confirms **there is no users.token_version column**. This repository neither queries nor invents such a column. Avatar metadata, group rates, usage cache and token-version resolution belong to other layers.

Email compatibility details:

1. Input normalization uses Go's explicit `TrimSpace` Unicode whitespace set and simple per-rune Unicode lowercase. Tests cover non-ASCII whitespace, dotted capital I and Greek sigma (avoiding Rust full/contextual lowercase differences). Zero-width space is not trimmed.
2. SQL retains the source predicate `LOWER(TRIM(email)) = $1`; it does not apply broader Unicode trimming to stored email. Empty normalized input follows Go's exact-original-email equality fallback.
3. Live candidates are sorted by ID; at most two IDs are fetched to prove zero/one/many. Zero returns `Missing`; more than one returns sanitized `Ambiguous`, with no selected identity and no input/row data in the error.
4. Soft-deleted users are excluded. Disabled users are not excluded. Groups come directly from `user_allowed_groups`, sorted by `group_id`, including relationships to deleted/disabled groups exactly as the Go loader does; there is no legacy-array fallback or group-table filtering.

## Transaction, cancellation and resource contract

- One `REPEATABLE READ, READ ONLY` transaction covers candidate selection, server-side size checks, profile fetch and relationship fetch. The snapshot prevents a check/fetch race and mixed-version profile/permission data.
- `SET LOCAL search_path = pg_catalog, public` and bounded `SET LOCAL statement_timeout` are applied inside that transaction; tables are explicitly qualified with `public`.
- Uses existing private `LocalStore.pool`, `admission`, `limits`, `QuarantinedClient` and `database_error`. Admission fails immediately when exhausted; connection acquisition and the whole operation have bounded deadlines.
- A connection becomes reusable only after a successful commit. Cancellation, statement/operation timeout, SQL/decode errors, `Missing`, ambiguity and data-limit errors discard it. There is no background retry, default identity or ambiguous first-match success.
- Input text is capped at 16 KiB. Every variable-size persistent text field (including encrypted secrets, notes, raw notification JSON and numeric text) is checked with `octet_length` on the server **before** fetching its bytes. The same snapshot protects the subsequent fetch. There are 14 bounded text values, so their aggregate payload is at most 224 KiB per identity, plus bounded scalar/relationship/protocol overhead; this is not an RSS claim.
- At most 1,024 allowed-group IDs are returned. A 1,025th sentinel row causes `DataLimit`; permission data is never silently truncated. Exact-boundary field/cardinality reads succeed unchanged.
- **Compatibility gate:** 16 KiB fields and 1,024 groups are deliberate hard resource refusals, not proof that all legitimate existing Go data will be accepted. These limits are currently compile-time constants, not runtime configurable. A source-data distribution audit and a separately tested/configurable large-data policy remain required before claiming complete existing-data compatibility; do not silently truncate or relabel these errors as missing users.
- SQL errors retain only SQLSTATE via the parent's sanitizing helper. They never include query parameters, database DETAIL, email, hashes or encrypted secrets.

## Reproducible commands

Run from `D:\文档\deepseek-harness\sub2api-rust`. Every PowerShell process sets its own toolchain environment:

```powershell
$env:CARGO_HOME='D:\文档\deepseek-harness\default-workspace\.tools\cargo'
$env:RUSTUP_HOME='D:\文档\deepseek-harness\default-workspace\.tools\rustup'
$env:PATH="$env:CARGO_HOME\bin;D:\文档\deepseek-harness\default-workspace\.tools\mingit\cmd;$env:PATH"
$env:SUB2API_LOCAL_DB_TESTS='1'
cargo test -p sub2api-store --test identity_postgres --offline -- --ignored --test-threads=1
```

The fixture has no connection-string override. It checks the fixed database name `sub2api_rust_identity_test`, role `postgres`, numeric loopback `127.0.0.1`, port `55432`, PostgreSQL16 and all 306 unchanged upstream migrations **before** fixture writes. It uses uniquely synthetic `rust-identity-<pid>-<nanoseconds>` rows and deletes only fixture-created IDs. It never drops a schema/database, touches another database, prints stored data/secrets, performs HTTP or paid calls, or accesses the network beyond the requested loopback PostgreSQL connection.

Formatting is restricted to the assigned Rust files:

```powershell
rustfmt --edition 2024 rust/store/src/identity.rs rust/store/tests/identity_postgres.rs
rustfmt --check --edition 2024 rust/store/src/identity.rs rust/store/tests/identity_postgres.rs
cargo clippy -p sub2api-store --lib --test identity_postgres --offline -- -D warnings
```

## Executed RED / GREEN evidence

The TDD skill was loaded first. Tests were written against compiling public-API scaffolding that returned `Missing`; no identity database read was implemented before the behavioral RED.

| Stage | Command/result |
| --- | --- |
| Behavioral RED | Exact opt-in command above: **0 passed, 8 failed**, exit 1, 9.26 s. Persisted disabled/default identities incorrectly returned `Missing`; normalized duplicate assertion failed; exact group-boundary read returned `Missing`; Unicode and field-boundary reads returned `Missing`; snapshot/cancel readers failed to reach a database query. These are actual executed behavioral assertions. An earlier test-literal compile repair was not counted as RED. |
| GREEN, same tests | Exact same opt-in command: **8 passed, 0 failed, 0 ignored**, exit 0, 2.28 s (3.57 s build). |
| Scoped formatting / lint | `rustfmt --check` on only the two owned Rust files, and focused `cargo clippy ... -- -D warnings`: both exit 0. |
| Broader store regression | `cargo test -p sub2api-store --offline`: library **3/3 passed**; opt-in database tests remained ignored as intended. The concurrently developed, out-of-scope `settings_postgres::invalid_resource_limits_and_empty_batches_do_not_require_a_database` failed at its line 223 with `LocalOnly`; reported to the lead, not edited here. This command was not represented as fully green. |

The eight PostgreSQL behaviors cover:

- Persistent source fields, disabled user, original email, exact large/negative balances, TOTP, notification fields, microsecond timestamps and redacted debug.
- Missing/soft-deleted users and null/default fields.
- Exact-string-distinct duplicate normalized email and soft-deleted duplicate exclusion.
- Go Unicode trim/simple lowercase plus blank-input fallback.
- Exact 16 KiB acceptance and oversized multibyte notes/encrypted secret/notification JSON rejection; oversized input rejection.
- Exactly 1,024 group IDs accepted, 1,025 rejected without truncation.
- Concurrent commit while the relationship read is blocked, proving a single consistent profile/relationship snapshot.
- Deterministically observed database lock, immediate admission rejection, task cancellation, server statement timeout, operation timeout, quarantined connection removal and subsequent successful recovery.

Two synthetic fixtures abandoned by deliberately failing RED lock tests were subsequently positively identified by namespace, exact expected cancel/snapshot email ownership and exact row counts, removed only from the fixed identity test database in a checked transaction. Final synthetic user/group counts were both zero. No public endpoint, authentication policy, password verification, session/JWT behavior, writes, migrations or release/integration claim is included in this foundation.
