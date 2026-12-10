# API-key authentication repository validation (experimental)

Scope: `rust/store/src/api_key.rs` only. It supplies data for a future real
`/v1` relay path; no relay route uses it yet, and this is not a claim of gateway
or billing parity.

## Interface

`LocalStore::api_key_auth(&str) -> Result<ApiKeyAuth, ApiKeyError>`

- Exact equality on `api_keys.key` (unique index), no trim or case folding.
- `k.deleted_at IS NULL`, `u.deleted_at IS NULL`; a soft-deleted key or user is
  `Missing`, indistinguishable to an unauthenticated caller.
- A soft-deleted group keeps `group_id` but yields `group = None`, matching the
  original eager-load filter.
- Group `status` is returned unchanged; HTTP policy belongs to the transport.
- Money and rate columns are read as `::text` so PostgreSQL numeric scale is
  preserved exactly (`quota` numeric(20,8), `groups.rate_multiplier`
  numeric(10,4)).
- `ApiKeyAuth`/`ApiKeyGroup` have redacted `Debug` and no serialization; the
  credential itself is never stored in the returned record.

## Resource policy

- Incoming credential bounded to 1024 bytes (`MAX_API_KEY_CREDENTIAL_BYTES`),
  with empty input rejected before any database work.
- Two rows are fetched only to prove a duplicate; `DataLimit` on ambiguity.
- All variable-size columns are bounded by a scalar `octet_length` preflight in
  the same repeatable-read, read-only transaction before any content is fetched.
  Per-field 16 KiB, IP JSON 16 KiB each, aggregate 64 KiB.
- Shared parent pool, admission semaphore, acquire/operation deadlines and
  statement timeout; the existing quarantine closes the socket on any error,
  cancellation or timeout.

## Actual executed evidence

`SUB2API_LOCAL_DB_TESTS=1 cargo test -p sub2api-store --test api_key_postgres
--offline -- --ignored --test-threads=1` against the fixed disposable
`sub2api_rust_apikey_test` (asserted database name, `127.0.0.1`, port 55432,
user `postgres`, 306 migrations):

- Behavioural RED: 0/5 passed. Real failures observed were `Store(Database(
  "unknown"))` from an untyped `$2` size parameter, a wrong `Jsonb` parameter
  type, and an incorrect numeric-scale expectation (`1.2500` vs `1.25000000`).
  These were implementation/test defects, not skipped assertions.
- After fixes: **5/5 passed** — live key with joined user/group values, exact
  equality rejection of trimmed/case-changed variants, soft-deleted key / user /
  soft-deleted group distinction, disabled statuses returned to the caller,
  missing and oversized input bounds, oversize IP JSON refusal, and bounded pool
  admission with dropped-future release. Synthetic rows are deleted by each test.

Not covered: IP allow/deny matching, quota/expiry HTTP decisions, group
permission checks, `last_used_at` touch, Redis invalid-auth throttling, provider
scheduling or any relay request. No production database or deployment was used.