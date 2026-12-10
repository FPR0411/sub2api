# Bounded PostgreSQL settings foundation validation

Validated locally on 2026-12-10. This is a repository foundation, not settings-service or full-backend parity. Only `src/settings.rs`, `tests/settings_postgres.rs`, and this note are owned by this task; no manifest, lockfile, or `lib.rs` changes were made by it.

## Source contract discovered

- `backend/internal/repository/setting_repo.go:49-82`: `Get` returns `ErrSettingNotFound`, not an empty/default value; `GetValue` propagates it. `Set` creates/upserts on `key` with a new `updated_at`.
- Same file `:99-143`: `GetMultiple` omits absent keys but preserves stored empty strings. Empty get/set batches return immediately. `SetMultiple` is one bulk upsert, using one timestamp for every entry. `GetAll` returns all raw key/value pairs.
- Same file `:145-148`: `Delete` is an idempotent hard delete. Upserts replace value/timestamp without replacing the existing ID.
- `backend/ent/schema/setting.go:26-47` and `backend/ent/migrate/schema.go:1529-1540`: exact table `settings`, columns `id` (int64 identity), `key` (unique, max 100; Ent requires nonempty on writes), `value` (PostgreSQL text), `updated_at` (timestamptz). There is no invented `created_at` or soft-delete column. Key limits use UTF-8 bytes; values are not trimmed, normalized, parsed, or defaulted.
- `backend/internal/service/setting_service.go:99-107` defines the seven Go repository methods. There is no Go repository `IsSet`; the added Rust `is_set` explicitly means row existence, including stored empty values. It does **not** mean the service's nonempty-secret/configured policy.
- `backend/internal/service/setting_parse.go:21-31` initializes defaults only for not-found and propagates other failures. Rust repository methods never initialize defaults and never turn a database failure into not-found, false, or an empty map.

Specialized Go methods `SetContentModerationConfig` (live-group locking) and `ReplaceExistingAdminAPIKey` (update-only rotation) are not implemented here. They must not be emulated by unconditional generic upserts in a future service integration.

## API and secrets

`LocalStore::settings(SettingsLimits)` validates caps and returns a borrowing `SettingsRepository` sharing the existing private pool, admission semaphore, resource limits, `QuarantinedClient`, and `database_error`.

| Method | Result/semantics |
| --- | --- |
| `get(key)` | `Setting` with ID, exact key/value and `SystemTime` timestamp; `SettingsError::NotFound` for absence |
| `get_value(key)` | `SettingValue`, same missing/empty/error distinction |
| `get_many(&[&str])` | `SettingsValues`, missing omitted, duplicate input keys collapse into the result map |
| `get_all()` | Complete `SettingsValues` or an explicit bounds error, never a truncated map |
| `set(key, value)` | Upsert, preserving ID, updating value and timestamp |
| `set_many(&[SettingWrite])` | Preflight entire batch; one transactional `unnest` upsert and one application-clock timestamp; duplicate keys rejected because the Go input map cannot contain duplicates |
| `delete(key)` | Idempotent hard delete |
| `is_set(key)` | Existence only, without reading the raw value |

`Setting`, `SettingValue`, `SettingsValues`, and `SettingWrite` redact their Debug output (including keys). None implements serialization or Display of raw values. Values are accessible only through explicit internal accessors/iteration, not a public HTTP DTO. Callers receiving exposed `&str` remain responsible for secret handling. Database errors retain only SQLSTATE through the existing sanitizer; no SQL, server DETAIL, keys, or values are logged by this module. Commit/operation ambiguity is explicit and never automatically retried.

Short read-only DTO audit: `backend/internal/handler/dto/settings.go:367-454` has a whitelist-shaped public response; its admin DTO `:53-75` exposes configured flags rather than SMTP/captcha secrets. `setting_parse.go:344-356` computes such flags from nonempty values. This repository intentionally does not reproduce DTO fields, business defaults, fallback rules, parsing, caches, or secret-configured policy. A later service/DTO layer must preserve those source rules and must not serialize the raw repository map.

## Resource and cancellation behavior

| Cap | Default | Hard maximum |
| --- | ---: | ---: |
| UTF-8 key bytes | 100 | 100 |
| UTF-8 value bytes | 1 MiB | 4 MiB |
| Input entries / returned query rows | 4,096 | 16,384 |
| Aggregate input key+value bytes (keys only for reads) | 4 MiB | 16 MiB |
| Aggregate output key+value bytes | 4 MiB | 16 MiB |

All caps must be positive and may be lowered. These are resource settings, not application setting defaults. Batches count supplied entries, even duplicate read keys. Empty values are valid; empty write keys are not. Empty lookup/delete keys retain Go filtering semantics. NUL text is explicitly rejected, not altered.

Writes validate every entry and the aggregate before admission/database I/O. Reads first select at most `query_rows + 1` IDs and byte lengths in a materialized metadata-only CTE; raw values are joined/returned only if row count, per-field and aggregate checks pass in that same SQL snapshot. Oversized stored values yield a typed error rather than truncated text or partial results. Both server statement timeout (`SET LOCAL`) and the parent operation deadline apply. Pool acquisition is time-bounded and admission is fail-fast. Every database operation uses a transaction, and failed/cancelled leases are quarantined, closing their driver/socket instead of returning a possibly busy client to the pool. Only a completed successful transaction marks a lease clean.

Byte caps measure application key/value bytes, not protocol/collection overhead or RSS. This is not a benchmark or memory-usage claim. Commit-outcome fault injection was not performed.

## Database safety

The lead confirmed creation of `sub2api_rust_settings_test` as a clone of the original306 baseline at `127.0.0.1:55432`, user `postgres`, trust authentication. Every mutating integration test requires `SUB2API_SETTINGS_DB_TESTS=1`, uses that fixed connection configuration, and asserts `current_database()` equals the fixed name before writes. No database URL is accepted from the environment. Tests use unique synthetic keys, parameterized SQL and exact-key cleanup. The 100-byte boundary key also includes the unique fixture prefix. No schema is dropped/created/altered and no other database is accessed by this suite. Table locks and row locks are transaction-scoped. Failed exploratory test runs can leave uniquely named synthetic rows in this disposable clone; no wildcard deletion is used.

## Executed TDD evidence

Skill loaded: `workbuddy-test-driven-development`. Tests were written against a compiling no-op/not-found scaffold before the repository implementation.

Working directory for the following commands: `D:\文档\deepseek-harness\sub2api-rust\rust`. Each PowerShell process used this environment prefix:

```powershell
$env:CARGO_HOME='D:\文档\deepseek-harness\default-workspace\.tools\cargo'
$env:RUSTUP_HOME='D:\文档\deepseek-harness\default-workspace\.tools\rustup'
$env:PATH="$env:CARGO_HOME\bin;D:\文档\deepseek-harness\default-workspace\.tools\mingit\cmd;$env:PATH"
$env:SUB2API_SETTINGS_DB_TESTS='1'
```

### RED: actual executed behavioral assertion

```powershell
cargo test -p sub2api-store --test settings_postgres --offline roundtrip_missing_empty_upsert_and_delete_match_go_repository -- --ignored --test-threads=1
```

Result: exit 1, **0 passed / 1 failed**, compiled and connected successfully. Failure at the then-line48:

```text
successful set must create a retrievable row, including empty values
```

The scaffold returned success for `set` but not-found for the subsequent `get`. This was a persistence assertion failure, not an import, compilation, or environment failure.

### GREEN: same focused command after implementation

The exact same command passed: **1 passed / 0 failed**, 0.07s. Initial complete real-DB suite then passed **6 / 6**, 1.21s.

### Final expanded contract and regression commands

```powershell
rustfmt --edition 2024 store/src/settings.rs store/tests/settings_postgres.rs
cargo test -p sub2api-store --test settings_postgres --offline -- --ignored --test-threads=1
cargo test -p sub2api-store --offline
cargo clippy -p sub2api-store --test settings_postgres --offline -- -D warnings
```

Final integration result: **7 passed / 0 failed**, 1.74s:

1. Bounded pool acquisition while another settings operation holds the only connection; waiting caller's admission is released and the pool remains reusable.
2. Batches preserve empty values, omit missing keys, share timestamps, preserve IDs and reject invalid/duplicate inputs atomically.
3. Aborting both blocked writes and blocked reads quarantines clients, releases admission, rolls back cancelled writes and recovers through the same bounded pool.
4. Byte/row/input/output limits reject rather than truncate; 100-byte keys and four-byte Unicode values round-trip at the exact boundary.
5. Missing vs empty, parameterized SQL-shaped content, upsert identity/timestamp, Debug redaction and idempotent hard delete.
6. Server statement and client operation deadlines return explicit errors; a timed-out batch cannot leave its first insert behind; blocked reads also obey the server deadline.
7. Oversized preexisting stored values are rejected for both single/all reads; existence can still be checked without fetching them.

Offline store regression result: **3 unit tests + 1 nonignored settings test passed**. The nonignored settings test checks invalid caps and zero-I/O empty batches (`snapshot().connections == 0`). Other database suites were compiled but intentionally ignored: 8 identity, 15 existing billing/local, 7 settings tests. They were not run against any other database by this task. Clippy for this integration target passed with `-D warnings`.

Intermediate validation findings were fixed, not counted as behavioral RED: an initial nonignored test accidentally appended a second Config port and correctly hit `LocalOnly`; it now uses only the fixed config and never connects. A test borrow-order compilation error was corrected. Concurrent auth dependency edits briefly prevented offline resolution (`bcrypt`); the lead restored cached dependency/lock readiness before the final runs. An acquisition test initially conflated an artificial 80ms acquisition cap with immediate fresh connection creation after abort: one recovery timed out, a diagnostic isolated rerun passed. The final test isolates acquisition timeout with an existing holder completing; separate read/write cancellation tests retain actual abort/quarantine/reconnect assertions using the normal 1s store deadline. No production limit or assertion about rollback/quarantine was relaxed.

Full-workspace release/build validation remains the lead's integration responsibility. No HTTP/network service integration, commits, pushes, public response changes, or production-parity claims were made.
