# Profile extras READ foundation validation

Validated locally on 2026-12-11 (Asia/Shanghai). This is a bounded internal PostgreSQL repository, not a public profile DTO, user-existence policy, HTTP endpoint, or claim of complete backend parity.

## Public raw projection contract

```rust
use sub2api_store::{LocalStore, profile::{ProfileExtras, ProfileError, StoredAvatar, StoredAuthIdentity}};
// async fn LocalStore::profile_extras_by_id(&self, user_id: i64)
//     -> Result<ProfileExtras, ProfileError>
```

`ProfileExtras` has `avatar: Option<StoredAvatar>` and `identities: Vec<StoredAuthIdentity>`.

`StoredAvatar` preserves all six source-selected fields:

- `storage_provider: String`
- `storage_key: String`
- `url: String`
- `content_type: String`
- `byte_size: i64` (lossless SQL cast from the actual PostgreSQL `INT` column)
- `sha256: String`

`StoredAuthIdentity` preserves:

- `provider_type`, `provider_key`, `provider_subject`: strings, **Go TrimSpace only**, no lowercase or other normalization.
- `issuer: Option<String>`: unchanged, including whitespace and empty versus null.
- `verified_at: Option<SystemTime>`.
- `metadata_json: String`: exact PostgreSQL `metadata::text` JSONB representation, not a preselected metadata subset or a reconstruction.
- `created_at`, `updated_at`: `SystemTime`, preserving PostgreSQL microseconds.

All three raw types have entirely redacted `Debug` and **no serialization implementation**. They contain private/profile data and must never be serialized as an HTTP response. A separately allowlisted pure projection layer consumes them; it owns public provider summaries, subject hints, avatar effective URLs/source inference, metadata interpretation, user settings and caller policy.

The caller separately reads/authorizes `users`. The source extras queries do not join users or filter status/deleted state, so this method does not invent a `Missing` outcome: no avatar is `None`, no identity rows is an empty vector, and those results are legitimate even for a nonexistent user ID. Rows retained for a soft-deleted/disabled user are not independently suppressed here. This is not permission to bypass the caller's user lookup.

`ProfileError` distinguishes `DataLimit`, `Timeout` and `Store(StoreError)`. Failures are never converted into empty successful extras. The parent's sanitizing database helper exposes only SQLSTATE, not query text, row content, PostgreSQL DETAIL, URL, provider subject or issuer.

## Unchanged authoritative source references

Read without editing:

- `backend/internal/repository/user_profile_identity_repo.go`, `ListUserAuthIdentities` (335-360): selects this user's identities; trims only provider type/key/subject; preserves issuer, verified time, copied metadata, created/updated times.
- The same source, `GetUserAvatar` (730-763): selects exactly `storage_provider, storage_key, url, content_type, byte_size, sha256` from `user_avatars`; no row means nil avatar.
- `backend/ent/schema/auth_identity.go`: table name, persistent fields, nullable issuer/verified time, JSONB metadata, time mixin and no soft-delete mixin.
- `backend/migrations/108_auth_identity_foundation_core.sql`: actual `auth_identities` SQL column types, unique provider identity and user foreign key.
- `backend/migrations/110_pending_auth_and_provider_default_grants.sql`: actual `user_avatars` SQL column types and unique `user_id` index.

No `users.avatar_url`, authentication secret, speculative SQL column, channel record or legacy fallback is invented. Identity records use deterministic ascending identity ID internally; the source list does not assign a business preference order, so callers must not interpret row order as provider priority.

## Snapshot and resource contract

Uses the existing private parent `pool`, `admission`, `limits`, `QuarantinedClient` and `database_error`; no second pool, runtime or independent admission system is created.

1. Immediate `try_acquire_owned` admission and bounded pool acquisition.
2. One `REPEATABLE READ, READ ONLY` transaction for the complete extras read.
3. Inside it, `SET LOCAL search_path = pg_catalog, public` and bounded `SET LOCAL statement_timeout`. Tables are explicitly `public` qualified.
4. First query only scalar `octet_length(... )::bigint` size metadata for avatar text fields; at most two rows to defensively detect an invalid uniqueness contract.
5. Query only scalar size metadata for identity text and `metadata::text`, ordered by ID, with an N+1 row sentinel. No avatar/identity string or JSONB blob has been fetched into client memory at this stage.
6. Reject field, cardinality or cumulative-size violations **before any content fetch**. The repeatable-read snapshot prevents a size-check/fetch TOCTOU race.
7. Fetch bounded avatar/identity content from that same snapshot, decode fields, commit, then mark the client reusable.

Public refusal constants:

| Constant | Limit |
| --- | --- |
| `MAX_PROFILE_FIELD_BYTES` | 16,384 UTF-8 bytes per ordinary string, including issuer and avatar URL/storage key |
| `MAX_PROFILE_METADATA_BYTES` | 65,536 bytes per `metadata::text` value |
| `MAX_PROFILE_TOTAL_BYTES` | 1,048,576 cumulative raw text/metadata bytes across avatar plus identities |
| `MAX_PROFILE_IDENTITIES` | 128 identities; the 129th scalar sentinel causes `DataLimit` |

The cumulative bound counts all fetched text before trimming, including raw JSONB text. Scalar row metadata, timestamps, vectors, protocol buffers and allocator overhead are additional bounded overhead, **not an RSS claim**. No hidden truncation or partial successful avatar/identity response is allowed. Even individually valid fields fail if their cumulative payload exceeds the aggregate cap.

These are deliberately fixed resource-refusal limits, not proof that all legitimate large historical Go data is accepted. Existing-data distribution/audit and any future configurable-limit policy remain compatibility gates. Do not silently truncate data or report a limit error as a missing/empty profile.

Only a successfully committed transaction is returned to the pool. External task cancellation, operation timeout, server statement timeout, SQL/decode errors and limit refusal discard the connection via the parent's quarantine guard. No automatic retry is performed. A profile read's commit ambiguity does not create writes; it is still returned as a sanitized error and the connection discarded.

## Reproducible local test commands

Run from `D:\文档\deepseek-harness\sub2api-rust`; each PowerShell process sets its own toolchain environment:

```powershell
$env:CARGO_HOME='D:\文档\deepseek-harness\default-workspace\.tools\cargo'
$env:RUSTUP_HOME='D:\文档\deepseek-harness\default-workspace\.tools\rustup'
$env:PATH="$env:CARGO_HOME\bin;D:\文档\deepseek-harness\default-workspace\.tools\mingit\cmd;$env:PATH"
$env:SUB2API_LOCAL_DB_TESTS='1'
cargo test -p sub2api-store --test profile_postgres --offline -- --ignored --test-threads=1
```

The fixture hardcodes `sub2api_rust_profile_test`, `postgres`, numeric loopback `127.0.0.1:55432`, PostgreSQL16 and **306 unchanged upstream migrations**; it verifies all of these before fixture writes. There is no URL/configuration override to accidentally target another database. Only uniquely synthetic `rust-profile-<pid>-<nanoseconds>` user/identity/avatar rows are inserted, and cleanup deletes only IDs created by that fixture. Both RED and GREEN cleanup occur before final behavior assertions, including the blocked-reader cases.

No schema drop/public reset, migration, production data, identity/settings/migration/panel database access, HTTP/network call beyond the requested local database, upstream/paid API, commit or push is part of these tests. No secret/profile row values are printed. A final fixed-profile count query found **zero synthetic users, zero synthetic identities and zero synthetic avatars**.

## Executed TDD evidence

The TDD skill was already loaded in this session. A compiling raw-type/API scaffold returned empty extras; six database tests were written and executed before implementing the read.

| Stage | Actual result |
| --- | --- |
| Behavioral RED | Exact opt-in command above: **0 passed, 6 failed**, exit 1, 7.17 seconds. Stored avatar was omitted; retained deleted-user identity count was 0 instead of 1; 128-identity boundary was 0 instead of 128; exact-size avatar boundary was absent; snapshot and cancellation tests did not reach the expected actual blocked database query. No compiler/import/environment failure was counted as RED. |
| GREEN, same tests | Exact same opt-in command: **6 passed, 0 failed, 0 ignored**, exit 0, 2.38 seconds (4.53-second build). |
| Focused strict lint | `cargo clippy -p sub2api-store --lib --test profile_postgres --offline -- -D warnings`: passed, exit 0. |
| Broader store regression | `cargo test -p sub2api-store --offline`: passed, 3 library tests plus the nonignored settings resource test; other opt-in database tests intentionally ignored. No other database was opened by this command. |
| Scoped formatting | `rustfmt --check --edition 2024 rust/store/src/profile.rs rust/store/tests/profile_postgres.rs`: passed, exit 0. `git diff --check` restricted to the assigned paths passed. |

The six database tests cover:

- All six avatar fields; user-isolated identity rows; trimmed keys/subjects; issuer whitespace preservation; nullable issuer/verified time; exact JSONB text; microsecond timestamps; fully redacted raw-type debug.
- Legitimate no-avatar/empty-identities/nonexistent-user extras and no invented users/status/deleted join.
- Exact 16 KiB text and 64 KiB metadata acceptance, oversized multibyte avatar storage key/URL and identity key/subject/issuer rejection, and metadata >64 KiB rejection.
- 128 identities accepted; N+1 refused; individually valid metadata records exceeding the cumulative 1 MiB cap refused without partial results.
- Avatar size read followed by a blocked identity read while another transaction changes both avatar and identity rows: response remains one consistent pre-commit snapshot.
- Deterministically observed database lock; immediate shared admission refusal; async task cancellation; statement and operation deadlines; zero retained pool/admission state after cancellation/error; successful recovery reads.

Only the assigned `rust/store/src/profile.rs`, `rust/store/tests/profile_postgres.rs` and this document were modified for this task. `lib.rs` registration, dependencies and server projection belong to the lead/other agent. No manifests, lockfile, identity source or unchanged Go/frontend sources were edited. No `cargo fmt --all` was run.
