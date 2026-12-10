# PostgreSQL migration compatibility (experimental, local only)

This crate ports the migration boundary in the unchanged v0.2.28
`backend/internal/repository/migrations_runner.go`. It is a library, not yet the
server startup path or a production deployment tool. Original SQL and Go/Vue
sources remain in place. Remote database targets are deliberately rejected.

## Implemented contract

- Build-time embedding of all **306 original root `*.sql` files**; no SQL copies
  or source rewrites. Lexicographic filename order, Go-compatible whitespace
  trimming and SHA256 of trimmed content, comments preserved in hashes.
- Dedicated PostgreSQL session with advisory lock **694208311321144027**, 500 ms
  lock retry, independent connection/lock/total/default-statement deadlines.
- Exact-match or one of the **17 filename-specific historical checksum sets**.
  Matching applied files skip mode validation and repair checks; the historical
  checksum is not rewritten. Blank files skip ledger checks entirely.
- Normal migration SQL plus its ledger record share a transaction. `*_notx.sql`
  retains upstream's deliberately limited semicolon splitter/substrings/line
  comment rules; all statements are validated before repairs, then each original
  statement runs independently and the ledger is written once after all succeed.
- All seven fixed-name invalid-index repair cases, including both indexes in
  migration 226. Valid indexes are not replaced. Payment duplicate precheck runs
  before deleting an invalid payment index; empty and NULL trade numbers are
  excluded, whitespace trade numbers are not.
- Atlas alignment precedes application: public-table probes match upstream, an
  empty Atlas table is seeded from the latest **file** including a blank one,
  one final `.sql` suffix is removed, and an existing nonempty Atlas is untouched.
  No files means `baseline` with an empty hash, not SHA256(empty).
- Corrupt legacy checksum decoding is a typed, sanitized error, not a panic.

## Resource and cancellation boundaries

One active call per shared/cloned `LocalMigrator`, no waiting admission queue.
Extra calls return `Busy` before a connection. Catalogs are capped at 1024 files,
16 MiB total SQL and 255 filename bytes; duplicates, path separators and NUL are
rejected before connection. Comment filtering uses a bounded output string,
not an input-line-sized vector of slice descriptors. Limits are resource policy,
not measured RSS.

On task cancellation or total deadline, an independent cleanup task retains the
admission permit and established driver, attempts an out-of-band PostgreSQL
`CancelRequest` within one second, then aborts/awaits the driver and releases the
permit. Closing TCP alone was tested and found insufficient: a sleeping backend
kept the session lock. Timeout does not enqueue unlock behind a still-running
query. Normal completion explicitly unlocks and closes the dedicated session;
no migration connection is returned to a pool.

`statement` is an initial server default, **not a hard maximum**: unchanged
upstream SQL can override `SET LOCAL statement_timeout`. The external total
deadline and CancelRequest path were tested with a file disabling the server
timeout. A crash, runtime teardown during cleanup, network partitions and lost
commit acknowledgement remain distinct failure cases; they are not certified
by these local cancellation tests. Retry a migration with its original filename
and content; inspect the ledger on ambiguous outcomes.

## Executed RED -> GREEN evidence

Commands below used cached dependencies and a portable PostgreSQL 16.16 instance
on numeric loopback `127.0.0.1:55432`, no production or paid upstream connections.
DB tests refuse to run without `SUB2API_LOCAL_DB_TESTS=1` and the fixed disposable
`sub2api_rust_migration_test` database. Tests reset only that database's public
schema; do not point them at an existing user's database.

1. `cargo test -p sub2api-migrations --lib --offline`: initial four behavior tests
   failed against stubs. A subsequently discovered all-whitespace SHA test failed
   with a slice panic, then passed after using Go's whitespace set with safe trim.
2. `cargo test -p sub2api-migrations --test local_postgres --offline -- --ignored --test-threads=1`:
   initial seven real-DB assertions failed against the no-op runner; all passed
   after dedicated-session/transaction/notx/Atlas implementation.
3. Invalid-index and payment-precheck tests failed with unchanged invalid-index
   OID / missing duplicate rejection; after repairs all nine DB tests passed.
4. Full catalog test failed `0 != 306` against empty embedding. After direct
   original-SQL embedding, all 306 files applied in Rust; reopening skipped all
   306, retained synthetic user ID and exact8 balance, and kept original hashes.
5. Independent review found real defects, each reproduced before fixing:
   30-second `pg_sleep` cancellation failed the 2-second lock-release assertion;
   a total100ms deadline returned only after5s queued-unlock timeout; repeated
   `.sql` suffix, nonpublic metadata, Unicode dotless-i mode and nullable legacy
   checksum all failed their explicit assertions. These all passed after bounded
   CancelRequest, exact Atlas probes/suffix, Unicode case handling and typed scan.
6. Latest executed focused result: **8 pure tests + 17 opted-in real PostgreSQL
   tests passed**, including the full306 chain. Strict migration-only Clippy
   `--all-targets -- -D warnings` and release build also passed locally. Additional
   independent edge-case regression assertions are being integrated; their mere
   presence must not be counted as executed proof.

Windows shells must set the repository-documented `CARGO_HOME`, `RUSTUP_HOME` and
cargo-bin PATH per process. Ordinary workspace tests skip ignored DB tests. A
separate `rust-postgres.yml` workflow is being added to run real DB tests; until a
specific run succeeds, its existence is not CI execution evidence.

## Remaining integration gates

No HTTP/startup wiring, real-user database rehearsal, backup/restore rollout,
remote TLS configuration, cross-process crash-at-every-boundary proof or full
application parity is claimed. Migration compatibility is one component of the
requested complete Rust backend replacement, not completion of that objective.

### Final integrated verification — 2026-12-11

The independently reviewed ledger-insert failure cases (ordinary rollback versus
notx persistent index) and all-statements-prevalidated case were added and really
executed: the migration suite now has20 opted-in PostgreSQL passes, not17. All8
pure migration tests passed in the integrated workspace run. Strict workspace
Clippy, format, tests and release build also passed. This does not expand HTTP,
startup, remote-target or real-user rollout claims; see
`RUST_FOUNDATIONS_VALIDATION.md`.
