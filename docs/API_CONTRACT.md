# SecureVault — API Contract

**Base URL:** `/api/v1`  
**Content-Type:** `application/json`  
**Default Body Limit:** `64 KiB` (`2 MiB` exclusively for `PUT /api/v1/vault/re-encrypt`)

---

## 1. Response Envelopes & Error Codes

### Success Envelope
```json
{
  "success": true,
  "data": {},
  "message": "Operation completed successfully"
}
```

### Error Envelope
```json
{
  "success": false,
  "error": {
    "code": "UNAUTHORIZED",
    "message": "Authentication required"
  }
}
```

| Error Code | HTTP Status | Meaning |
|---|---|---|
| `VALIDATION_ERROR` | `400` / `422` | Malformed JSON, invalid UUID/base64, out-of-range length, invalid field format |
| `UNAUTHORIZED` | `401` | Missing/invalid/expired JWT, revoked session, inactive account, invalid credentials |
| `CSRF_INVALID` | `403` | Missing or mismatched `sv_csrf` cookie / `X-CSRF-Token` header |
| `ORIGIN_FORBIDDEN` | `403` | Missing or non-allowlisted `Origin` header on state-changing request |
| `FORBIDDEN` | `403` | Insufficient role privilege (e.g., `admin` on `/vault*`, `user` on `/admin*`, self-deactivation) |
| `NOT_FOUND` | `404` | Resource missing or owned by a different user (non-disclosing ownership failure) |
| `CONFLICT` | `409` | Email already registered, vault already initialized, duplicate `item_id`, or `expected_key_version`/item-set mismatch |
| `PAYLOAD_TOO_LARGE` | `413` | Request exceeds route body limit |
| `RATE_LIMITED` | `429` | Route-tier `tower_governor` quota exceeded |
| `SERVICE_UNAVAILABLE` | `503` | Database readiness probe failed or backend dependency unreachable |
| `INTERNAL_ERROR` | `500` | Unhandled server error (never leaks SQL errors or stack traces) |

---

## 2. CSRF & Origin Rules

All state-changing routes (`POST`, `PUT`, `PATCH`, `DELETE`) require:
1. `Origin` header matching configured `ALLOWED_ORIGIN` (e.g., `http://localhost:5173`).
2. `sv_csrf` cookie + matching `X-CSRF-Token` request header validated via HMAC (`CSRF_HMAC_SECRET`) and constant-time equality.

---

## 3. Endpoints

### 3.1 System & CSRF

| Method | Path | Auth | Rate Tier | Notes |
|---|---|---|---|---|
| `GET` | `/health` | Public | None | Lightweight process liveness probe (`{ status: "ok", service: "securevault-backend" }`, zero DB checks). |
| `GET` | `/api/v1/health` | Public | General | Readiness probe added in Phase 03/04: returns `{ status: "ok", database: "ok" }` (`503` if DB unreachable). |
| `GET` | `/api/v1/auth/csrf` | Public / Auth | General | Issues `sv_csrf` cookie (`SameSite=Lax`, `Path=/`) and returns `{ csrfToken }`. |

---

### 3.2 Authentication & Sessions

| Method | Path | Auth | Rate Tier | Request / Response Summary |
|---|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public | Strict Register | Body: `{ email, password }`. Validates email + strong password (`>= 12` chars). Assigns `role = "user"`. Returns `201` `{ id, email, role }`. Does **not** set session cookie (redirects UI to `/login`). |
| `POST` | `/api/v1/auth/login` | Public | Strict Login | Body: `{ email, password }`. Verifies Argon2id hash & `status == "active"`. Creates `sessions` row, sets `HttpOnly` `sv_session` JWT cookie, returns `200` `{ user: { id, email, role, status, has_vault } }`. |
| `POST` | `/api/v1/auth/logout` | Auth | General | Revokes current `jti` (`revoked_at = NOW()`), clears `sv_session` cookie, logs `logout`. |
| `GET` | `/api/v1/auth/me` | Auth | General | Returns `{ id, email, role, status, has_vault, created_at }` (`has_vault` is always `false` for `admin`). |
| `GET` | `/api/v1/auth/sessions` | Auth | General | Lists active/recent sessions for current user `{ id, is_current, created_at, expires_at, revoked_at }`. Never returns `token_id` or JWT. |
| `DELETE` | `/api/v1/auth/sessions/:id` | Auth | Sensitive | Revokes own session `:id` (`404` if missing or belongs to another user). Clears cookie if revoking current session. |
| `POST` | `/api/v1/auth/change-password` | Auth | Sensitive | Body: `{ current_password, new_password }`. Verifies current password, updates Argon2id hash, revokes **all** sessions for user, clears cookie, returns `200`. |

---

### 3.3 Vault & Encrypted Items (`role = user` only; `admin` receives `403 FORBIDDEN`)

| Method | Path | Auth | Rate Tier | Request / Response Summary |
|---|---|---|---|---|
| `POST` | `/api/v1/vault` | User | Sensitive | Initializes single vault (`409` if already exists). Body: `{ kdf_algorithm: "argon2id", kdf_params: { memory_kib, iterations, parallelism }, kdf_salt, encryption_algorithm: "AES-256-GCM", encrypted_sentinel, verification_nonce }`. Base64 fields validated (`kdf_salt` = 16B, `verification_nonce` = 12B, `encrypted_sentinel` >= 16B & <= 256B). Returns `201` vault metadata. |
| `GET` | `/api/v1/vault` | User | General | Returns vault metadata `{ id, user_id, kdf_algorithm, kdf_params, kdf_salt, encryption_algorithm, encrypted_sentinel, verification_nonce, key_version, created_at, updated_at }` (`404` if uninitialized). |
| `GET` | `/api/v1/vault/items` | User | General | Lists all opaque encrypted items owned by authenticated user `{ items: VaultItemDto[] }`. |
| `POST` | `/api/v1/vault/items` | User | General | Body: `{ id, ciphertext, nonce, schema_version }`. `id` is client-generated UUIDv4 ([ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)); `nonce` base64 = 12B; `ciphertext` base64 = 16B..16KiB; `schema_version = 1`. Returns `201` `VaultItemDto` (`409` on duplicate `id`). |
| `GET` | `/api/v1/vault/items/:id` | User | General | Returns single `VaultItemDto` scoped by `id` AND `user_id` (`404` if absent or owned by another user). |
| `PUT` | `/api/v1/vault/items/:id` | User | General | Body: `{ ciphertext, nonce, schema_version }`. Updates encrypted item scoped by `id` AND `user_id` (`404` otherwise). |
| `DELETE` | `/api/v1/vault/items/:id` | User | General | Deletes item scoped by `id` AND `user_id` (`404` otherwise). |
| `PUT` | `/api/v1/vault/re-encrypt` | User | Sensitive (`2 MiB` cap) | Atomic Master Password change. Body: `{ expected_key_version, kdf_algorithm, kdf_params, kdf_salt, encrypted_sentinel, verification_nonce, items: [{ id, ciphertext, nonce, schema_version }] }`. Locks vault + items `FOR UPDATE`, verifies `expected_key_version` and exact full-set ID match (`409` on mismatch), increments `key_version`, commits atomically. |

---

### 3.4 Activity Endpoints

| Method | Path | Auth | Rate Tier | Request / Response Summary |
|---|---|---|---|---|
| `GET` | `/api/v1/activity` | Auth | General | Paginated query (`?limit=50&offset=0`) of current user's `audit_logs` rows returning `{ id, event_type, event_source, metadata, created_at }`. |
| `POST` | `/api/v1/activity/events` | User | Sensitive | Allowlisted body `{ event_type: "vault_unlocked" | "vault_locked_manual" | "vault_locked_auto" }`. Persists with `event_source = "client_reported"` ([ADR-0003](file:///d:/Projects/securevault/docs/decisions/0003-client-reported-activity-endpoint.md)). |

---

### 3.5 Administration Endpoints (`role = admin` only; `user` receives `403 FORBIDDEN`)

| Method | Path | Auth | Rate Tier | Request / Response Summary |
|---|---|---|---|---|
| `GET` | `/api/v1/admin/dashboard` | Admin | General | Aggregate counts only: `{ total_users, active_users, inactive_users, initialized_vaults, total_vault_items, failed_logins_24h, rate_limit_events_24h }`. |
| `GET` | `/api/v1/admin/users` | Admin | General | Query `?search=&status=&limit=25&offset=0`. Returns `{ users: [{ id, email, role, status, has_vault, created_at, updated_at }], total }`. Never returns `password_hash`. |
| `PATCH` | `/api/v1/admin/users/:id/status` | Admin | Sensitive | Body: `{ status: "active" | "inactive" }`. Rejects self-modification with `403 FORBIDDEN`. Atomically updates status, revokes all sessions for `:id` if `inactive`, and writes `admin_user_status_changed` audit event. |
| `GET` | `/api/v1/admin/security-events` | Admin | General | Query `?event_type=&limit=50&offset=0`. Returns `server_verified` audit events (`{ id, user_id, event_type, ip_address, metadata, created_at }`). Never exposes `client_reported` events as server alerts or any vault content. |

---

## 4. Client-Side Encrypted Credential Payload (`schema_version = 1`)

Encrypted inside `vault_items.ciphertext` (UTF-8 JSON before AES-256-GCM encryption):

```json
{
  "serviceName": "GitHub",
  "websiteUrl": "https://github.com",
  "username": "alice@example.com",
  "password": "generated-or-user-password",
  "notes": "Optional private note",
  "category": "work",
  "tags": ["dev", "sso"]
}
```

- **AAD strings**:
  - Sentinel: `"securevault:v1:sentinel:{user_id}:1"`
  - Vault Item: `"securevault:v1:item:{vault_id}:{item_id}:{schema_version}"`
- **Timestamps**: `created_at` and `updated_at` come authoritatively from `vault_items` server columns.

