# Phase 07 — Backend Vault APIs & Encrypted Vault Persistence

This document records the authoritative Phase 07 backend implementation for **SecureVault**, covering opaque encrypted Vault and Vault Item persistence, strict role/ownership enforcement, atomic Master Password re-encryption, bounded pagination, Personal Activity History (`server_verified` and `client_reported`), and verification results against live PostgreSQL.

---

## 1. Scope & Implemented Endpoints

Phase 07 implements the **8 `/api/v1/vault*` endpoints** and **2 `/api/v1/activity*` endpoints** defined in [API_CONTRACT.md](file:///d:/Projects/securevault/docs/API_CONTRACT.md) and [IMPLEMENTATION_PLAN.md](file:///d:/Projects/securevault/docs/IMPLEMENTATION_PLAN.md):

| Method | Path | Role Access | Body Limit Tier | Handler |
|---|---|---|---|---|
| `POST` | `/api/v1/vault` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::vault::initialize_vault` |
| `GET` | `/api/v1/vault` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::vault::get_vault` |
| `GET` | `/api/v1/vault/items` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::vault::list_vault_items` |
| `POST` | `/api/v1/vault/items` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::vault::create_vault_item` |
| `GET` | `/api/v1/vault/items/{id}` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::vault::get_vault_item` |
| `PUT` | `/api/v1/vault/items/{id}` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::vault::update_vault_item` |
| `DELETE` | `/api/v1/vault/items/{id}` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::vault::delete_vault_item` |
| `PUT` | `/api/v1/vault/re-encrypt` | `user` only (`403` for `admin`) | Dedicated `2 MiB` | `handlers::vault::reencrypt_vault` |
| `GET` | `/api/v1/activity` | Any authenticated user | Default (`64 KiB`) | `handlers::activity::list_activity` |
| `POST` | `/api/v1/activity/events` | `user` only (`403` for `admin`) | Default (`64 KiB`) | `handlers::activity::record_client_event` |

> [!NOTE]
> The three remaining read-only administrator endpoints (`/api/v1/admin/dashboard`, `/api/v1/admin/users`, `/api/v1/admin/security-events`) and `tower_governor` route-tier rate limiting remain intentionally outside Phase 07 scope per [IMPLEMENTATION_PLAN.md](file:///d:/Projects/securevault/docs/IMPLEMENTATION_PLAN.md).

---

## 2. Layered Backend Module Map

All Phase 07 code follows the strict separation `routes -> middleware -> handlers -> services -> repositories -> models / dto / utils / errors`:

- **Dependencies**: [Cargo.toml](file:///d:/Projects/securevault/backend/Cargo.toml) promoted `base64 = "0.23.1"` into `[dependencies]` for strict RFC 4648 decoding/encoding without introducing external crypto crates on the backend.
- **DTOs**: [dto/vault.rs](file:///d:/Projects/securevault/backend/src/dto/vault.rs) (`KdfParamsDto`, `InitializeVaultRequest`, `VaultDto`, `VaultItemsQuery`, `CreateVaultItemRequest`, `UpdateVaultItemRequest`, `VaultItemDto`, `VaultItemsListResponse`, `ReencryptItemRequest`, `ReencryptVaultRequest`) and [dto/activity.rs](file:///d:/Projects/securevault/backend/src/dto/activity.rs) (`ClientActivityEventType`, `CreateActivityEventRequest`, `ActivityQuery`, `ActivityEventDto`, `ActivityListResponse`), exported via [dto/mod.rs](file:///d:/Projects/securevault/backend/src/dto/mod.rs).
- **Extractors & Validation**: [utils/extractors.rs](file:///d:/Projects/securevault/backend/src/utils/extractors.rs) (`ValidatedQuery<T>`, `ValidatedJson<T>`, `ValidatedPath<T>`, `OptionalClientIp`) and [utils/validation.rs](file:///d:/Projects/securevault/backend/src/utils/validation.rs) (`decode_base64_exact`, `decode_base64_bounded`, `encode_base64`, `validate_uuid_v4`, `validate_vault_crypto_metadata`, `validate_schema_version`, `validate_pagination`).
- **Repositories**: [repositories/vaults.rs](file:///d:/Projects/securevault/backend/src/repositories/vaults.rs), [repositories/vault_items.rs](file:///d:/Projects/securevault/backend/src/repositories/vault_items.rs), and [repositories/audit_logs.rs](file:///d:/Projects/securevault/backend/src/repositories/audit_logs.rs), registered in [repositories/mod.rs](file:///d:/Projects/securevault/backend/src/repositories/mod.rs).
- **Services**: [services/vault.rs](file:///d:/Projects/securevault/backend/src/services/vault.rs) and [services/activity.rs](file:///d:/Projects/securevault/backend/src/services/activity.rs), registered in [services/mod.rs](file:///d:/Projects/securevault/backend/src/services/mod.rs).
- **Handlers & Routes**: [handlers/vault.rs](file:///d:/Projects/securevault/backend/src/handlers/vault.rs), [handlers/activity.rs](file:///d:/Projects/securevault/backend/src/handlers/activity.rs), [routes/vault.rs](file:///d:/Projects/securevault/backend/src/routes/vault.rs), [routes/activity.rs](file:///d:/Projects/securevault/backend/src/routes/activity.rs), and [routes/api.rs](file:///d:/Projects/securevault/backend/src/routes/api.rs).
- **Tests**: [tests/vault_integration.rs](file:///d:/Projects/securevault/backend/tests/vault_integration.rs) (5 PostgreSQL integration tests) plus [tests/health_check.rs](file:///d:/Projects/securevault/backend/tests/health_check.rs) updated so unknown-route probe `"/api/v1/vault"` uses `"/api/v1/nonexistent"` now that `/api/v1/vault` is a live authenticated route.

---

## 3. Zero-Knowledge Boundary & Opaque Ciphertext Storage

- **No plaintext knowledge**: The backend never receives, processes, validates semantically, logs, or persists the user's Master Password, derived `CryptoKey`, or plaintext credential JSON.
- **No backend vault decryption**: `backend` performs zero AES-256-GCM or Argon2id operations on vault payloads; PostgreSQL stores opaque `BYTEA` blobs (`kdf_salt`, `encrypted_sentinel`, `verification_nonce`, `ciphertext`, `nonce`) alongside non-secret algorithm metadata (`kdf_algorithm`, `kdf_params`, `encryption_algorithm`, `key_version`, `schema_version`).
- **Redacted `Debug` implementations**: `InitializeVaultRequest`, `CreateVaultItemRequest`, `UpdateVaultItemRequest`, `ReencryptItemRequest`, and `ReencryptVaultRequest` implement manual `fmt::Debug` printing only byte/string lengths, identifiers, algorithms, and item counts — never raw ciphertext, salts, sentinels, or nonces.
- **Database constraint alignment**: All byte bounds and identifiers match [0001_initial_schema.sql](file:///d:/Projects/securevault/backend/migrations/0001_initial_schema.sql) and [CRYPTOGRAPHY_IMPLEMENTATION.md](file:///d:/Projects/securevault/docs/CRYPTOGRAPHY_IMPLEMENTATION.md) without modifying existing migrations.

---

## 4. Strict Validation, Body Limits & Error Mapping

### 4.1 Request DTOs & Query Parameters

- Every JSON request struct and query struct carries `#[serde(deny_unknown_fields)]`, causing unknown fields (e.g., `"password"`, `"user_id"`, or unknown query parameters like `?sort=user_id`) to fail cleanly with `400 VALIDATION_ERROR` via `ValidatedJson<T>` and `ValidatedQuery<T>`.
- Path UUID parameters use `ValidatedPath<Uuid>`, mapping malformed UUIDs and SQL-injection strings cleanly to `400 VALIDATION_ERROR`.
- Validated constraints enforced in [validation.rs](file:///d:/Projects/securevault/backend/src/utils/validation.rs) and services:
  - `kdf_algorithm`: strictly `"argon2id"`.
  - `kdf_params`: `memory_kib` in `65_536..=524_288`, `iterations` in `3..=20`, `parallelism` in `1..=4`.
  - `encryption_algorithm`: strictly `"AES-256-GCM"`.
  - Standard RFC 4648 Base64 (`STANDARD`):
    - `kdf_salt`: exactly `16` decoded bytes.
    - `verification_nonce` and item `nonce`: exactly `12` decoded bytes.
    - `encrypted_sentinel`: `16..=256` decoded bytes.
    - Item `ciphertext`: `16..=16_384` decoded bytes.
  - `POST /api/v1/vault/items` item `id`: must be strictly `UUIDv4` (`Version::Random`, per ADR-0001).
  - `schema_version`: strictly `1`.
  - `PUT /api/v1/vault/re-encrypt` `expected_key_version`: `>= 1`.
  - Pagination bounds:
    - `GET /api/v1/vault/items`: `limit` default `200` (allowed `1..=500`), `offset >= 0`.
    - `GET /api/v1/activity`: `limit` default `50` (allowed `1..=100`), `offset >= 0`.
  - `POST /api/v1/activity/events` `event_type`: strictly `ClientActivityEventType` (`vault_unlocked`, `vault_locked_manual`, `vault_locked_auto`) per ADR-0003.

### 4.2 Dedicated `2 MiB` Re-Encryption Body Limit

In [routes/api.rs](file:///d:/Projects/securevault/backend/src/routes/api.rs) and [routes/vault.rs](file:///d:/Projects/securevault/backend/src/routes/vault.rs):

- All standard endpoints (`/auth/*`, `/admin/*`, `/activity/*`, and `/vault*` CRUD routes) are governed by `RequestBodyLimitLayer::new(settings.request_body_limit_bytes)` (default `64 KiB`), preserving custom limit overrides tested in `health_check.rs`.
- `PUT /api/v1/vault/re-encrypt` is merged inside `vault_routes` with its own isolated `RequestBodyLimitLayer::new(REENCRYPT_BODY_LIMIT_BYTES)` and `DefaultBodyLimit::max(REENCRYPT_BODY_LIMIT_BYTES)` (`REENCRYPT_BODY_LIMIT_BYTES = 2 * 1024 * 1024`), permitting payloads above `64 KiB` up to `2 MiB` while rejecting payloads above `2 MiB` with `413 PAYLOAD_TOO_LARGE`.

---

## 5. Authorization, Isolation & Atomic Re-Encryption

### 5.1 Role Separation & Cross-User Isolation

- **Middleware guards**: All `/api/v1/vault*` and `/api/v1/activity*` routes sit behind `csrf_and_origin_guard` (`Origin` + HMAC-bound `X-CSRF-Token` on `POST`/`PUT`/`DELETE`).
- **Administrator prohibition (`ADR-0002`)**: All 8 `/api/v1/vault*` endpoints and `POST /api/v1/activity/events` extract `RequireRegularUser(user)`, returning `403 FORBIDDEN` when invoked by an `admin` account.
- **Self-only Activity History**: `GET /api/v1/activity` extracts `AuthenticatedUser` and queries `audit_logs WHERE user_id = $1`, ensuring both Regular Users and Administrators observe only their own history.
- **Server-derived ownership & `404` non-disclosure**: `user_id` is always read from the verified session (`AuthenticatedUser`), never from JSON or query parameters. Missing or cross-user vaults and vault items return identical `404 NOT_FOUND` responses (`SEC-02`), backed in PostgreSQL by composite foreign key `fk_vault_items_vault_owner (vault_id, user_id)` and `vaults_user_id_key`.
- **Duplicate conflict handling**: Duplicate vault initialization for the same user or duplicate item UUID returns `409 CONFLICT`.

### 5.2 Atomic Master Password Re-Encryption (`PUT /api/v1/vault/re-encrypt`)

`services::vault::reencrypt_vault` guarantees all-or-nothing Master Password rotation inside a single PostgreSQL transaction:

1. Validates `expected_key_version >= 1`, vault KDF/sentinel/nonce inputs, absence of duplicate item IDs (`409 CONFLICT`), and every submitted item's `ciphertext`, `nonce`, and `schema_version`.
2. Begins transaction and locks the user's `vaults` row with `SELECT ... FOR UPDATE` (`404 NOT_FOUND` if uninitialized).
3. Verifies `vault.key_version == req.expected_key_version`, returning `409 CONFLICT` on optimistic concurrency mismatch.
4. Locks all stored item IDs (`SELECT id FROM vault_items WHERE vault_id = $1 AND user_id = $2 ORDER BY id ASC FOR UPDATE`) and checks exact `HashSet<Uuid>` equality (`db_set == submitted_set`), returning `409 CONFLICT` on missing or extra items.
5. Updates every encrypted item row, updates vault KDF/salt/sentinel/nonce metadata while atomically incrementing `key_version = key_version + 1`, and writes a `vault_reencrypted` `server_verified` audit row containing only `vault_id`, `previous_key_version`, `new_key_version`, and `reencrypted_item_count`.
6. Commits atomically (any database error or check failure rolls back the entire transaction cleanly).

### 5.3 Audit Trail

`repositories::audit_logs` records all mutating vault operations atomically in the same transaction under `event_source = 'server_verified'`:
- `vault_initialized`
- `vault_item_created`
- `vault_item_updated`
- `vault_item_deleted`
- `vault_reencrypted`

Client lock/unlock notifications via `POST /api/v1/activity/events` are recorded with `event_source = 'client_reported'` (`vault_unlocked`, `vault_locked_manual`, `vault_locked_auto`).

---

## 6. Verification Summary

All automated checks were executed against live PostgreSQL (`securevault_app_db` on `127.0.0.1:5432`) after final code edits:

| Check | Command | Observed Result |
|---|---|---|
| Rust formatting | `cargo fmt --all -- --check` | Passed (exit `0`) |
| Rust linting | `cargo clippy --all-targets --all-features -- -D warnings` | Passed, zero warnings (exit `0`) |
| Rust build | `cargo build --all-targets` | Passed (exit `0`) |
| Backend unit tests | `cargo test` (`lib.rs`) | **23 passed, 0 failed** |
| Auth integration tests | `cargo test` (`auth_integration.rs`) | **6 passed, 0 failed** |
| Database integration tests | `cargo test` (`database_integration.rs`) | **4 passed, 0 failed** |
| Health check tests | `cargo test` (`health_check.rs`) | **8 passed, 0 failed** |
| Vault & activity integration tests | `cargo test` (`vault_integration.rs`) | **5 passed, 0 failed** (`46/46` total Rust tests) |
| Live HTTP binary smoke test | `securevault-backend.exe` (`BACKEND_PORT=18080`, `Invoke-WebRequest`) | Passed `15/15` HTTP calls (`health`, `csrf`, `register`, `login`, vault init/get, item create/list/put/delete, `activity` post/get, `re-encrypt` `key_version=2`, `logout`; temporary test user cleaned up afterward) |
| Rust dependency audit | `cargo audit` | **0 vulnerabilities** across 242 dependencies |
| Frontend regression | `pnpm typecheck`, `pnpm lint`, `pnpm test`, `pnpm build`, `pnpm audit` | **16/16** Vitest tests passed; Vite build & `pnpm audit` (`No known vulnerabilities found`) exited `0` (`pnpm format:check` continues to report pre-existing unformatted Phase 01/06 baseline files only; Phase 07 made no frontend changes) |
| Infrastructure & DB schema | `docker compose config --quiet` & `psql` table/constraint inspection | Passed; all 6 tables and all `vaults` / `vault_items` / `audit_logs` constraints intact |

---

## 7. Next Phase Boundary

Phase 07 stops strictly before Phase 08:
- **Remaining roadmap**: Phase 08–09 (Frontend application foundation, authentication flows, vault UI screens, activity UI, admin overview UI), Phase 10 (full-stack end-to-end verification), Phase 11 (`tower_governor` rate limiting & `SEC-01`–`SEC-15` security test matrix), Phase 12 (SonarQube analysis & remediation), and Phase 13 (academic assessment report).
