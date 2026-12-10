# Password compatibility and bounded-worker validation

Implemented 2026-12-10/11 (Asia/Shanghai). This is an authentication primitive foundation, not an HTTP login service, password-policy replacement, session implementation, or claim of complete Go parser parity.

## Public API

```rust
use sub2api_auth::password::{PasswordWorker, PasswordLimits, PasswordError};

// Construct once at the service boundary, then clone the shared facade.
let worker = PasswordWorker::new(PasswordLimits::default())?;
// async fn hash(&self, password: &[u8]) -> Result<PasswordHash, PasswordError>
// async fn verify(&self, password: &[u8], hash: &str) -> Result<bool, PasswordError>
// fn active_workers(&self) -> usize
```

`PasswordHash` is an opaque persistence value with explicit `expose_hash()`, redacted `Debug`, and no serialization implementation. Passwords are passed as raw byte slices, never normalized, trimmed, decoded as text, or included in errors/logs. The worker's `Debug` exposes only limits and active count. Errors contain no input, stored hash, underlying bcrypt error, or panic payload:

- `InvalidLimits`: invalid worker configuration.
- `PasswordTooLong`: generation input exceeds 72 **bytes**, not characters.
- `InputTooLong`: verification password/hash exceeds a byte cap.
- `MalformedHash`: invalid/unsupported standard stored encoding.
- `CostLimit`: valid bcrypt cost exceeds the configured ceiling, rejected before CPU work.
- `Busy`: no worker permit; immediate refusal, no waiting admission queue.
- `WorkerUnavailable`: a blocking worker did not return normally.
- `HashingFailed`: standard bcrypt hashing/randomness failed, without leaking library error text.

Wrong passwords return `Ok(false)`. Malformed hashes are typed failures. Service adapters must not convert `Busy`, cost/resource refusal or internal failures into successful authentication, and should apply their own external error-disclosure policy.

## Source compatibility

Authoritative unchanged sources read:

- `backend/internal/service/user.go`, `SetPassword` (102-108) and `CheckPassword` (111-113): `bcrypt.GenerateFromPassword(..., bcrypt.DefaultCost)` and `bcrypt.CompareHashAndPassword` over untrimmed bytes.
- `backend/go.mod`: Go 1.27.4, `golang.org/x/crypto v0.58.0`.
- Exact cached `golang.org/x/crypto@v0.58.0/bcrypt/bcrypt.go`: generation >72 rejection (95-104), comparison (108-125), appended NUL handling (217-240), parser behavior (168-194, 265-292).
- Exact cached `golang.org/x/crypto@v0.58.0/blowfish` key expansion used by bcrypt.
- Pinned Rust `bcrypt = 0.17.1` source, including default cost, truncation, formatting and constant-time verification.

No custom cryptography was implemented. Hashing and constant-time password checking use the pinned bcrypt crate; format/base64 checks are bounded preflight validation using existing library decoders.

Behavior preserved for standard hashes:

- Generation explicitly uses **cost 10**, not the Rust bcrypt crate's default 12, random OS salt, and `$2a$` formatting to match Go output.
- Exactly 72 bytes are accepted for generation; >72 is rejected before ownership/allocation/spawn. Rust `non_truncating_hash` cannot be used directly because its appended-NUL length rule also rejects exactly 72 bytes. An explicit Go length check plus the standard crate hash routine is used instead.
- Verification supports standard `$2a$`, `$2b$`, `$2y$` and `$2x$` hashes accepted by Go. Cost is parsed and bounded before bcrypt work.
- Embedded NUL is data, not a C-string terminator. Non-ASCII UTF-8 and arbitrary non-UTF-8 bytes remain raw bytes. No whitespace trimming occurs.
- Go generation rejects >72, but its comparison effectively uses the first 72 bytes through Blowfish key expansion. Verification preserves this behavior within its configurable input cap. The independently generated oracle includes matching >72 suffixes for ASCII and multibyte 72-byte passwords.
- Empty password and a single NUL compare equivalently under the source algorithm; embedded NUL in a nonempty password does not simply terminate it. These cases are explicitly covered by Go fixtures rather than assumed.

## Explicit resource and parser deviations / integration gates

`PasswordLimits` defaults to **2 workers**, maximum verification cost **12**, and maximum verification password size **4,096 bytes**. It is configurable with workers 1..=32, max cost 10..=16 and max verification bytes 72..=65,536. Generation cost stays fixed at Go's 10. Stored hash input has an absolute 1,024-byte preflight cap and a canonical 60-byte bcrypt encoding requirement.

These are deliberate fail-closed resource policies, **not full acceptance of every input Go accepts**:

- Go allows costs through 31; this foundation refuses costs above the configured ceiling **before** bcrypt calculation. Raising the ceiling is an explicit local capacity/security decision; no production CPU/latency guarantee is claimed.
- Go comparison accepts arbitrarily long supplied passwords; this worker refuses inputs above its configured byte cap. Standard <=72 generation behavior remains intact.
- Go's parser accepts additional noncanonical cases (legacy versionless hashes, arbitrary minor/older major versions, loosely checked delimiters, ignored trailing hash bytes and noncanonical salt base64 bits). This implementation intentionally rejects noncanonical encodings instead of duplicating permissive parsing. Canonical standard 2a/b/y/x is the tested subset. Existing-data audit and a separately tested compatibility decision remain required before claiming all stored Go hash strings are accepted.
- A service must create one bounded worker and share clones, not construct a new semaphore per request. The limit is per shared facade, not a global process singleton. External request admission, denial throttling and password-policy rules are separate integration work.
- No zeroization, secure-memory, actual RSS, CPU preemption or hard computation timeout guarantee is made. No hash/password `Debug`, logging or serialization is introduced.

## Cancellation and allocation contract

Input lengths/format/cost are checked before spawning. The shared semaphore uses `try_acquire_owned`; exhausted admission returns `Busy` immediately. Admission is acquired **before copying** borrowed input bytes/hash strings into owned buffers and before `spawn_blocking`, preventing an arbitrary unbounded per-request worker queue from this facade.

The **blocking closure owns the permit** for its entire lifetime. Cancelling the async caller only stops waiting: already scheduled/running bcrypt is not abortable and continues occupying admission until it actually finishes. A queued Tokio blocking job also retains its permit, so at most the configured number of this facade's jobs can exist in the runtime's shared blocking queue. Returning, failing or panicking drops the permit through normal RAII.

The test-only private blocking hook uses the exact same admission/copy/spawn path as production hash/verify. It signals when blocking work truly starts, blocks on an explicit release channel, cancels the async waiter, asserts the next request is still `Busy` and active count remains one, then releases the work and proves admission recovers. It does not pretend CPU work was aborted, does not depend on bcrypt duration, and always releases the blocked thread before intentional RED assertions.

## Independent Go fixtures

The lead obtained the exact pinned Go dependency into the existing module cache. This agent made **no network calls**. Fixture generation used `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`, installed Go 1.27.4 and an ignored `.local/password-oracle` module declaring `golang.org/x/crypto v0.58.0`; no backend/module source was modified.

The oracle called Go `GenerateFromPassword(password, 4)` for seven uniquely synthetic byte sequences: empty, raw leading/trailing whitespace, embedded NUL, UTF-8, 72 ASCII bytes, exactly 72 multibyte UTF-8 bytes and arbitrary invalid-UTF-8 bytes. For each generated hash it recorded exact Go `CompareHashAndPassword` outcomes for correct and wrong passwords and b/y/x prefix variants; additional cases covered NUL equivalence, no NUL termination, whitespace changes and >72 suffixes. Generation of 73 bytes was independently asserted to return `bcrypt.ErrPasswordTooLong`.

Result: **41 comparison vectors, 31 expected successes**, embedded self-contained in `tests/password_contract.rs` (only synthetic hashes/hex bytes). The Rust tests do not need Go, a fixture file, network or a database. The `.local` oracle source/module/output remain ignored, as confirmed by `git check-ignore`. Only counts—not actual hash/password data—were printed during generation. The final Rust default-cost generation tests separately validate newly generated `$2a$10$` hashes and successful round trips.

Offline oracle invocation used:

```powershell
$env:GOTOOLCHAIN='local'
$env:GOPROXY='off'
$env:GOSUMDB='off'
& 'D:\文档\deepseek-harness\default-workspace\.tools\go\bin\go.exe' `
    -C .local/password-oracle run -mod=mod .
```

## Executed RED / GREEN evidence

The TDD skill had already been loaded in this session. Both public behavior and cancellation were executed against compiling scaffolding **before** implementation.

Every PowerShell Rust invocation set:

```powershell
$env:CARGO_HOME='D:\文档\deepseek-harness\default-workspace\.tools\cargo'
$env:RUSTUP_HOME='D:\文档\deepseek-harness\default-workspace\.tools\rustup'
$env:PATH="$env:CARGO_HOME\bin;D:\文档\deepseek-harness\default-workspace\.tools\mingit\cmd;$env:PATH"
```

| Stage | Executed evidence |
| --- | --- |
| Cancellation RED | `cargo test -p sub2api-auth --offline --test password_contract --lib -- --test-threads=1`: the existing JWT library test passed; the password unit failed `caller cancellation must not free still-running CPU admission`, because the scaffold held the permit in the cancellable async frame. Cargo stopped before the integration suite. |
| API/oracle RED | `cargo test -p sub2api-auth --offline --test password_contract -- --test-threads=1`: **0 passed, 3 failed**, 0.01 s. Generation returned `HashingFailed`, first independent Go comparison was rejected, and invalid limits were incorrectly accepted. A transient concurrent JWT-lib `Debug` compiler issue occurred in an earlier attempt and was explicitly **not** counted as behavioral RED. |
| Same tests GREEN | `cargo test -p sub2api-auth --offline --test password_contract --lib -- --test-threads=1`: **2/2 library tests passed**, including cancellation retention; **3/3 integration tests passed**, exercising all 41 Go comparisons, exact generation length/format, malformed data, byte caps, configurable cost preflight and no-secret diagnostics. Integration runtime 1.01 s. |
| Strict focused lint | `cargo clippy -p sub2api-auth --lib --test password_contract --offline -- -D warnings`: **passed**, exit 0. A new toolchain Clippy fixture-decoder suggestion was fixed only in the owned test file before the successful run. |
| Full auth regression | `cargo test -p sub2api-auth --offline`: **18 tests passed** (2 library, 1 independent JWT golden, 12 JWT contracts, 3 password contracts), zero failures/ignored; password integration runtime 0.81 s. |

Formatting was restricted to the owned files, never `cargo fmt --all`:

```powershell
rustfmt --edition 2024 rust/auth/src/password.rs rust/auth/tests/password_contract.rs
rustfmt --check --edition 2024 rust/auth/src/password.rs rust/auth/tests/password_contract.rs
```

Only `rust/auth/src/password.rs`, `rust/auth/tests/password_contract.rs` and this document were edited for this task, plus the explicitly authorized ignored local oracle. The lead owns dependencies/lockfile and another agent/lead owns JWT/lib registration. No database, HTTP endpoint, paid call, commit, push, deployment, Go/frontend source edit, manifest edit or lockfile edit was performed by this password task.
