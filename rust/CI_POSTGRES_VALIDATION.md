# PostgreSQL CI environment correction

The failed run [48593594279](https://github.com/FPR0411/sub2api/actions/runs/48593594279), retrieved with `gh run view 48593594279 --repo FPR0411/sub2api --log-failed`, reached the identity PostgreSQL suite but failed all eight cases in the fixture's server-identity check (`rust/store/tests/identity_postgres.rs:63`). PostgreSQL reported `172.18.0.2`, while the unchanged safety assertion requires `127.0.0.1`. The following fixture assertion also requires server port `55432`; Docker's original `127.0.0.1:55432:5432` mapping does not change the server's own container address/port.

The workflow now initializes a dedicated PostgreSQL 16 cluster under `$RUNNER_TEMP/sub2api-postgres`, owned by the ephemeral runner user and listening directly on `127.0.0.1:55432`. Trust authentication is limited to this disposable CI setup, not deployment configuration. A SQL preflight verifies the actual server address and port, and an `always()` step stops only this cluster.

All existing test commands, opt-in variables, test assertions, and application/reference sources remain unchanged. This corrects the environment rather than weakening the local-only fixture. The failed hosted run is observed evidence; the revised hosted workflow has not yet been executed by this review. No claim of a passing corrected run is made here.
