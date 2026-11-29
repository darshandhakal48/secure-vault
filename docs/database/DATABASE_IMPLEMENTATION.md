# SecureVault — Database Implementation

**Phase:** 04 — Database Integration & Persistence Layer  
**Engine:** PostgreSQL 16 (`securevault_db` via `securevault_app_db` container)  
**Driver:** SQLx `0.9.1` (PostgreSQL-only features, `tls-none`, `default-features = false`)

---

## 1. Database Architecture & Least Privilege

- **Application Host → Docker Container**: The Axum backend runs directly on Windows and connects to `127.0.0.1:5432` via `DATABASE_URL`.
- **Non-Superuser Role**: Connections authenticate strictly as `securevault_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE`, created via [ADR-0006](file:///d:/Projects/securevault/docs/decisions/0006-non-superuser-app-db-role.md)).
- **SonarQube Isolation**: `sonarqube_db` remains on a separate Docker container and internal network with zero connection from the backend.

---

## 2. SQLx Dependency Configuration

`backend/Cargo.toml` configures SQLx `0.9.1` with `default-features = false` and strictly PostgreSQL features:

- `postgres`, `runtime-tokio`, `tls-none`, `macros` (for `#[derive(FromRow)]` and embedded `sqlx::migrate!`), `migrate`, `uuid`, `time`, `json`, `ipnet`.
- Replaced `chrono` (`RUSTSEC-2026-0543`, unmaintained) with actively maintained `time 0.3.55` (`time::OffsetDateTime`).
- MySQL, SQLite, and `any` drivers are deliberately omitted (isolating away `sqlx-mysql` / `mysql-rsa` and avoiding `RUSTSEC-2023-0071`).
- Runtime-checked parameterized queries (`sqlx::query` / `sqlx::query_as` with typed `FromRow` structs) are used instead of `sqlx::query!` so fresh checkouts compile offline without maintaining `.sqlx/` query cache files; every query and constraint is verified against live PostgreSQL in `tests/database_integration.rs`.

---

## 3. Configuration & Connection Pool

- `Settings::from_env()` validates `DATABASE_URL` (`postgres` or `postgresql` scheme, host, username, and database name path segment) and redacts `database_url` as `"[REDACTED]"` in `Debug` output. Never logged at startup or in HTTP errors.
- `backend/src/database/pool.rs` configures a bounded `sqlx::PgPool`:
  - `max_connections = 10`
  - `min_connections = 0`
  - `acquire_timeout = 5s`
  - `idle_timeout = 300s`
  - `max_lifetime = 1800s`
  - `PgSslMode::Disable` (matching local `tls-none` `127.0.0.1:5432` Docker setup)
- `localhost` → `127.0.0.1` normalization: because `docker-compose.yml` publishes `127.0.0.1:5432` (IPv4 only) and Windows resolves `localhost` to `[::1]` first (causing a ~21s IPv6 SYN stall past `acquire_timeout`), `parse_connect_options` resolves `"localhost"` to `"127.0.0.1"` so both existing `.env` files and explicit IPv4 URLs connect deterministically.

---

## 4. Startup Sequence & Migration Strategy

`backend/src/main.rs` enforces fail-fast initialization before binding the HTTP port:

1. Load and validate `Settings` (`DATABASE_URL` included).
2. Initialize `tracing`.
3. Connect bounded `PgPool` (`connect_pool`).
4. Verify live readiness (`check_readiness` → `SELECT 1`).
5. Apply versioned migrations automatically (`sqlx::migrate!("./migrations").run(&pool)`). Any migration failure aborts startup with exit code `1`.
6. Initialize `AppState`, build router, bind `TcpListener`, and serve until `Ctrl+C` (closing `pool` cleanly after drain).

---

## 5. Initial Schema (`backend/migrations/0001_initial_schema.sql`)

Implements [docs/DATABASE_SCHEMA.md](file:///d:/Projects/securevault/docs/DATABASE_SCHEMA.md) verbatim:

- **`users`**: normalized lowercase email `CHECK`, `role` (`user | admin`), `status` (`active | inactive`), Argon2id `password_hash` placeholder for Phase 05.
- **`vaults`**: 1:1 `UNIQUE (user_id)`, `kdf_algorithm = 'argon2id'`, 16-byte `kdf_salt`, `encryption_algorithm = 'AES-256-GCM'`, 16..256-byte `encrypted_sentinel`, 12-byte `verification_nonce`, `key_version >= 1`, and composite `UNIQUE (id, user_id)` (`uq_vaults_id_user_id`).
- **`vault_items`**: opaque `BYTEA` `ciphertext` (`16..16384` bytes) and `nonce` (`12` bytes), zero plaintext columns, and composite ownership FK `fk_vault_items_vault_owner` referencing `vaults (id, user_id)` `ON DELETE CASCADE`, indexed on `(user_id, vault_id, updated_at DESC)`.
- **`sessions`**: revocable JWT `token_id` (`jti`) index on `(user_id, expires_at) WHERE revoked_at IS NULL`.
- **`audit_logs`**: `event_source` (`server_verified | client_reported`), `INET` `ip_address`, `JSONB` `metadata`, `ON DELETE SET NULL` user reference.

---

## 6. Repositories, Transactions & Health Readiness

- `backend/src/models/mod.rs`: Typed `FromRow` structs (`UserRow` with redacted `password_hash` `Debug`, `VaultRow`, `VaultItemRow`, `SessionRow`, `AuditLogRow`).
- `backend/src/repositories/mod.rs`: Shared `begin_tx` helper and centralized `map_sqlx_error` mapping PostgreSQL SQLSTATE codes (`23505` → `Conflict`, `23503`/`23514`/`22P02` → `Validation`, pool exhaustion → `ServiceUnavailable`) without exposing SQL statements or credentials. Domain CRUD repositories are deferred to Phases 05 and 07 alongside their endpoints.
- **Health endpoints**:
  - `GET /health`: liveness probe independent of PostgreSQL (`200 OK`).
  - `GET /api/v1/health`: readiness probe calling `check_readiness(state.db())` (`SELECT 1` with `2s` timeout), returning `200 OK` (`database: "ok"`) or `503 SERVICE_UNAVAILABLE` (`Database readiness check failed`).

---

## 7. Running Migrations, Tests & Inspecting PostgreSQL (PowerShell)

Ensure infrastructure is running (`.\infrastructure\scripts\infra-up.ps1`), then from `backend/`:

```powershell
cargo test
cargo run
```

Inspect applied tables, constraints, and migration records directly in PostgreSQL:

```powershell
docker exec securevault_app_db psql -U securevault_app -d securevault_db -c "\dt"
docker exec securevault_app_db psql -U securevault_app -d securevault_db -c "SELECT version, description, success FROM _sqlx_migrations ORDER BY version;"
```

---

## 8. Known Limitations & Deferred Work

- **Local unencrypted TCP (`tls-none`)**: Appropriate only for `127.0.0.1:5432` local Docker; non-local/production deployments require `tls-rustls-ring-webpki` and PostgreSQL TLS certificates.
- **Deferred to Phase 05+**: `seed_admin` binary (requires Argon2id password hashing), user/session/audit/vault CRUD repository methods, authentication, JWT, CSRF, and rate limiting.

