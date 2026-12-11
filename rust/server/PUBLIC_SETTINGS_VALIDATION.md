# Public settings security and compatibility regression checks

Baseline: upstream v0.2.28 `aa5d53fe81509314f371d53e3b3aa6495ac88b00`; `backend/internal/handler/setting_handler.go`, `handler/dto/settings.go`, and `service/setting_public.go`.

On 2026-12-11, the opt-in PostgreSQL HTTP contract test reproduced the following failures before the corresponding fixes:

- The unauthenticated `custom_menu_items` response included two entries instead of filtering an admin-only entry; arbitrary extra JSON properties were also exposed.
- With email verification disabled, `password_reset_enabled` was returned as true; relaxed monitor boolean values also differed from the original.
- A 10000-row default page size was returned instead of the original's 20-row fallback, and page options were not normalized.
- The original database key `BALANCE_PAYMENT_DISABLED` was not mapped to `payment_balance_disabled`.

After the fixes, the same real-PostgreSQL test passed (2/2) on the explicitly opted-in disposable database at `127.0.0.1:55432/sub2api_rust_panel_test`:

```powershell
$env:SUB2API_LOCAL_DB_TESTS='1'
cargo test -p sub2api-server --test public_settings_postgres --offline --locked -- --ignored --test-threads=1
```

The fixture verifies the database name, user, address, port and migration count, and refuses to overwrite existing setting keys. It cleans inserted keys before asserting the response. Database tests remain opt-in; ordinary workspace tests do not exercise PostgreSQL. These corrections are not a claim of full public-settings parity: several OAuth, login-agreement, server-timezone and other upstream behaviors remain incomplete or unverified, and the Rust backend as a whole is experimental and not production-ready.
