# Local PostgreSQL billing validation — 2026-12-10

## What this proves, and what it does not

The Rust persistence boundary now executes real PostgreSQL transactions for the original billing command. It is **not wired into the HTTP gateway**, and is not permission to enable remote, billable relay. Browser authentication, account scheduling, usage-log persistence/recovery, Redis behavior and production startup integration remain incomplete. A subsequent local-only Rust migration port is documented below; it does not make application startup or existing-data rollout complete. The unchanged Vue preview is not evidence that its business APIs work.

Compatibility reference: Go v0.2.28, `aa5d53fe81509314f371d53e3b3aa6495ac88b00`. `git diff --exit-code aa5d53fe81509314f371d53e3b3aa6495ac88b00 -- backend frontend` returned 0 during this validation. Original Go and Vue source were retained unchanged.

## Environment and isolation

- Windows 11 Home, native processes; no Docker/WSL dependency used for these tests.
- Portable PostgreSQL **16.16**, listening only on numeric loopback `127.0.0.1:55432`.
- Original SQL files were applied to the fresh test baseline with `rust/store/bootstrap_test_db.ps1`: **306 migration records**. This script is a **test bootstrap**, not a port of the legacy production runner's checksum exceptions, advisory locking, nontransactional repairs or Atlas alignment.
- Billing tests use a separate, explicitly named disposable clone, `sub2api_rust_store_test`, cloned from `sub2api_rust_test`. Fixtures first assert the full 306-record schema, then create uniquely labeled synthetic users, keys, groups, subscriptions and accounts.
- No production URL, real account credentials, payment request, provider/model request or server deployment was used. Local-test opt-in is required even when selecting ignored tests.
- The test fixture driver is aborted on drop. Tests serialize through a shared async mutex; concurrency tests deliberately open concurrent operations inside that isolation.

## Implemented boundary

### `sub2api-billing`

- Builds the request fingerprint from **original** costs using ten-decimal Go-compatible formatting, before monetary quantization.
- Preserves the original field ordering, optional subscription ID, trimmed identity fields and optional payload hash. An explicitly provided nonempty fingerprint remains verbatim.
- Converts monetary inputs through their shortest decimal representation, then rounds half-away-from-zero to eight decimal places. It does not multiply a binary float by `1e8` to round it.
- Validates finite nonnegative costs, representable amounts, positive IDs, bounded counters/text and PostgreSQL string boundaries; rejects invalid values rather than silently coercing them.
- Includes the independent original-Go synthetic fingerprint vector `f1bc5e23c11f2b054ffab56ad25958b8137babc4023ba6afd42e374415fe27db`.

### `sub2api-store`

- Numeric-loopback-only PostgreSQL targets, including validation of `hostaddr` overrides; DNS/default/multiple/remote targets are rejected before connecting.
- Shared verified pool; default **4 owned pool connections**, **8 admitted operations**, 1-second acquisition deadline, 6-second operation deadline and 5-second statement deadline. Constructor rejects zero/excessive limits and unbounded deadlines. Admission does not create an unbounded queue.
- Cancelled/error operations discard their client rather than returning an incomplete transaction to the pool. The pool's snapshot counts owned entries, **not PostgreSQL server processes, application RSS or OS socket reclamation**. PostgreSQL may finish releasing a cancelled backend after the client closes; server-side capacity remains independently configured.
- One transaction claims `(request_id, api_key_id)`, checks hot/archive fingerprints, updates all applicable billing dimensions and commits. Archive replay rolls back its newly inserted hot claim.
- User balance uses exact decimal SQL parameters, permits debt and reports overdraft. Deleted keys skip their own counters but do not suppress the user charge.
- Subscription settlement updates all three usage dimensions, including completed usage settled after expiry. If both balance and subscription costs are supplied, **both apply**, matching the repository; ordinary command construction normally selects one.
- Lifetime key quota/status transition and 5-hour/24-hour/7-day USD windows follow the original SQL rules, including existing usage with NULL starts and deleted-key skipping.
- Account quota supports apikey/Bedrock/service-account eligibility, four SQL variants, type-safe omission guards, zero-row-only full fallback, rolling/fixed daily/weekly resets and preservation of unrelated JSON fields.
- Account crossing writes the original `account_changed` pending-deduplicated scheduler outbox event **inside the billing transaction**. Its SHA256/NUL-separated dedup material was independently checked by PostgreSQL's SHA256 implementation in the integration test. Outbox failure rolls back all billing effects.
- Returns the six post-update account quota values without rounding preexisting JSON numeric state. Threshold comparisons preserve the original float64 calculation; nonfinite/unrepresentable existing quota state fails closed.
- Timeout/commit ambiguity is explicit. Callers must reuse the **same request ID/key/fingerprint** when reconciling; there is no automatic retry with a fresh identity.

## Executed RED → GREEN evidence

Commands below ran against the code at this stage, not hypothetical examples. Cargo used the configured local toolchain/cache; dependency downloads were not part of these tests.

| Stage | Behavioral RED actually observed | GREEN actually observed |
|---|---|---|
| Billing normalization | Earlier `NotImplemented` result failed the original-Go vector and decimal assertions. | 6 billing unit tests passed. |
| Constructor policy | Both constructor tests failed because the initial scaffold accepted remote/invalid limits. | Both passed after validation. |
| Core SQL effects | All 9 initial PostgreSQL scenarios failed against the scaffold's empty/default result, including `assert!(first.applied)`. Missing dependencies were **not** counted as RED. | All 9 passed after real transactions/pooling. |
| Subscription and key windows | Existing 9 passed; 2 new scenarios failed with `UnsupportedEffect`. | Both passed. Actual subscription columns retain ten-decimal display scale (`0.0000781300`); incoming cost still quantizes to eight decimals. |
| Account quota/outbox | Existing 11 passed; 3 new scenarios failed with `AccountQuotaUnsupported` or missing expected database error. | All 14 passed after the atomic account/outbox port. |
| `hostaddr` bypass | Pure constructor assertion failed for a remote override of an otherwise loopback host; no socket was opened by this test. | Added override validation; all 3 constructor tests passed. |
| Full quota scan | A real numeric-overflow fixture failed because an earlier crossing short-circuited scanning later fields. | All three dimensions are parsed before enqueue/commit; all 15 database scenarios passed. |

Representative exact invocations:

```powershell
cargo test -p sub2api-store --lib --offline
$env:SUB2API_LOCAL_DB_TESTS = '1'
cargo test -p sub2api-store --test local_postgres --offline -- --ignored --test-threads=1
cargo fmt --all
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline
cargo build --workspace --release --offline
```

Final regression at this stage: **76 unit tests + 2 doctests passed**. Normal workspace execution deliberately reports **15 PostgreSQL tests ignored**; the separate opted-in invocation then ran all **15 successfully**. Do not describe ignored tests as executed by ordinary CI. Strict workspace Clippy passed after fixing formatting/style findings.

The 15 database scenarios cover exact costs, hot conflict/replay, archive rollback, debt/deleted keys, threshold/status behavior, missing user rollback, injected SQL rollback, eight concurrent same-identity calls, immediate admission refusal/cancellation, operation timeout/retry identity, mixed subscription settlement, three key windows, stale account hints, fixed-timezone account resets, deleted accounts injected transactional outbox failure and numeric-scan-overflow rollback. Their names group multiple assertions; they are not 15 endpoint-parity tests.

## Open acceptance gates

- The later local-only migration port now has source-specific checksum/repair/Atlas and full306-chain tests (see the dated continuation below). Production startup wiring, remote TLS targets, real-user upgrade/import rehearsal, backup/restore and crash-boundary rollout acceptance remain open. Fresh bootstrap or local library tests are not production migration certification.
- No HTTP-to-durable-settlement integration, usage-log insertion, crash-safe recovery journal, billing-worker shutdown/restart proof, cache invalidation or platform-quota flusher yet. **All production relay remains blocked.**
- No injected lost-COMMIT-ack test or crash-at-every-boundary recovery proof yet. The ambiguous-result API is conservative, not proof of completed recovery.
- Account quota malformed metadata/JSON shapes, all four hints, mode/weekday/DST boundaries and concurrent distinct identities require further differential coverage against the Go reference.
- No claim that a pool/semaphore ceiling equals measured RSS. No whole-stack memory/CPU/latency gain has been established by these tests.
- Full endpoint, CLI, provider, UI, payment, multimedia and operational closure remains governed by `RUST_FEATURE_MATRIX.md`; this work does not mark those contracts complete.

## Same-day continuation: source-compatible Rust migration library

The later `sub2api-migrations` implementation now embeds and executes all306
original SQL files itself. Latest focused local evidence is8 pure assertions
plus17 explicitly opted-in PostgreSQL16.16 tests; strict migration-only Clippy
and release build passed. See `rust/migrations/README.md` for the actual RED/GREEN
sequence, independent review findings and corrected CancelRequest behavior.

Evidence includes fresh application/reopening retaining synthetic IDs/exact8
balance, original ledger hashes, historical checksum compatibility, Atlas
ordering/public probes/blank latest file, transaction rollback versus partial
notx effects, all7 invalid-index repair mappings, payment-precheck order,
concurrent startup and cancellation of30-second SQL without waiting30 seconds.
The external total deadline was also tested against SQL overriding the default
server statement timeout. Dedicated cleanup retains its admission slot while
attempting bounded out-of-band cancellation.

This remains a **local-only library**. It is not wired into setup/startup, is not
a production migrator/backup strategy, and does not certify full old-user data
compatibility, crash-at-every-boundary recovery or full backend parity. A new
separate PostgreSQL CI workflow is authored but has no successful run claimed
here. Identity/settings/JWT work is parallel and needs its own final integrated
checks; none of it increases the route implementation count by itself.

## Integrated continuation — 2026-12-11

Root independently reran all103 ordinary assertions,2 doctests, strict workspace
Clippy, formatting and release build successfully. Separate opted-in PostgreSQL
runs passed20 migrations +15 billing +8 identity +7 settings =50 cases. The3 new
independent migration edge assertions passed; no new implementation was needed
for those already-correct ledger/preflight boundaries. See
`RUST_FOUNDATIONS_VALIDATION.md` for exact command scopes and remaining gates.
