# SecureVault — Security Architecture

## 1. Security Objectives & Dual-Password Model

SecureVault separates authentication from encryption across two independent secrets:

| Property | Account Password | Master Password |
|---|---|---|
| **Purpose** | Authenticate user to backend `Session` | Derive vault AES-256-GCM encryption key |
| **Where processed** | Browser → Backend over HTTP(S) | **Browser only** (Web Worker memory) |
| **Stored in DB?** | Argon2id PHC hash (`users.password_hash`) | **Never** (neither plaintext nor hash) |
| **Recovery in v1** | None | None (permanent loss of vault access if forgotten) |

---

## 2. Client-Side Cryptographic Architecture

### 2.1 Key Derivation (`Argon2id` via `hash-wasm`)
- Executed inside a dedicated Web Worker to isolate memory usage and keep the UI responsive.
- **Parameters (stored per vault in `vaults.kdf_params`)**:
  - Algorithm: `argon2id`
  - Memory (`m`): `65536` KiB (64 MiB)
  - Iterations (`t`): `3`
  - Parallelism (`p`): `1`
  - Salt: 16 bytes generated via `crypto.getRandomValues()`
  - Output length: 32 bytes (256 bits)
- The derived 32-byte key is imported via `crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"])` (`extractable = false`), and the transient `Uint8Array` buffer is overwritten with zeros (`fill(0)`) immediately after import.

### 2.2 Vault Verification Sentinel
- During Vault Initialization, the browser generates a 32-byte random sentinel (`crypto.getRandomValues`) and encrypts it with the derived `CryptoKey`:
  - Algorithm: `AES-256-GCM`
  - Nonce: fresh 12-byte (96-bit) CSPRNG nonce
  - AAD: UTF-8 bytes of `"securevault:v1:sentinel:{user_id}:1"` (`user_id` is obtained from `GET /api/v1/auth/me` prior to `POST /api/v1/vault`, whereas `vault_id` is assigned by PostgreSQL on vault creation and then used in item AAD below).

### 2.3 Vault Item Encryption & Decryption
- **Payload (`schema_version = 1`)**: JSON UTF-8 serialization of `{ serviceName, websiteUrl, username, password, notes, category, tags }`.
- **Encryption**:
  - Generate fresh 12-byte nonce (`crypto.getRandomValues(new Uint8Array(12))`) per encryption/update operation — **never reuse a nonce under the same key**.
  - `item_id` is generated client-side via `crypto.randomUUID()` on creation ([ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)).
  - AAD: UTF-8 bytes of `"securevault:v1:item:{vault_id}:{item_id}:{schema_version}"`.
  - Ciphertext + 16-byte GCM authentication tag and 12-byte nonce are encoded as strict standard base64 for API transport and stored as `BYTEA` in PostgreSQL.
- **Backend Structural Validation**:
  - `nonce` must decode to **exact 12 bytes**.
  - `ciphertext` must decode to **`>= 16` bytes** (GCM tag floor) and **`<= 16,384` bytes** (`16 KiB` cap per credential item).
- **Decryption**:
  - Any AES-GCM authentication tag failure or malformed JSON immediately rejects decryption with zero partial/corrupted UI rendering (`SEC-11`).

### 2.4 Master Password Change (`PUT /api/v1/vault/re-encrypt`)
1. User enters current Master Password → browser derives old key and decrypts verification sentinel locally.
2. Browser fetches all `vault_items` (`GET /api/v1/vault/items`) and decrypts every record in memory. If any single item fails authentication, abort immediately.
3. User enters new Master Password → browser generates a fresh 16-byte `kdf_salt`, derives new `CryptoKey`, generates a new 32-byte sentinel with fresh nonce, and re-encrypts every Credential with fresh 12-byte nonces.
4. Browser submits `{ expected_key_version, kdf_algorithm, kdf_params, kdf_salt, encrypted_sentinel, verification_nonce, items[] }` to `PUT /api/v1/vault/re-encrypt`.
5. Backend opens a PostgreSQL transaction, locks the `vaults` row (`FOR UPDATE`), verifies `key_version == expected_key_version`, locks all `vault_items` for the vault (`FOR UPDATE`), verifies the submitted item ID set matches the exact complete set of active item IDs in DB (rejecting mismatches with `409 Conflict`), updates every item + `vaults` (`key_version = key_version + 1`), and commits atomically.
6. Browser swaps the in-memory `CryptoKey` only after receiving `200 OK`.

### 2.5 Vault Lock & Memory Hygiene
- Manual lock, inactivity auto-lock (default 5 minutes), or page reload clears React state references to `CryptoKey` and decrypted credentials, returning to the locked state.
- **Documented Limitation**: JavaScript/V8 garbage collection cannot guarantee deterministic physical memory zeroization of strings or JS objects; browser process memory inspection or XSS/malicious extensions can expose unlocked secrets.

---

## 3. Password Generator & Local Security Health

- **Password Generator**: Uses `window.crypto.getRandomValues()` with rejection sampling (`maxValid = Math.floor(0x100000000 / charsetLength) * charsetLength`) to eliminate modulo bias. Defaults to length `16` with uppercase, lowercase, digits, and symbols enabled.
- **Local Security Health**: Powered exclusively offline by `@zxcvbn-ts/core` + `@zxcvbn-ts/language-common` + `@zxcvbn-ts/language-en`:
  - **Weak**: `score < 3`.
  - **Short**: `password.length < 12`.
  - **Reused**: Exact match across 2+ decrypted credentials computed in-memory via a temporary `Map<string, string[]>` (never persisted).

---

## 4. Authentication, Session, Cookie, and CSRF Controls

### 4.1 Account Password Hashing (`Argon2id`)
- **Algorithm & Parameters**: Server-side `Account Password` hashing uses `argon2 0.6` (`Argon2id` v19, **`m = 19,456 KiB` (19 MiB), `t = 2`, `p = 1`**, 32-byte tag, random 16-byte CSPRNG salt, encoded as PHC string `$argon2id$...`).
- **Execution & Concurrency Protection**: Hashing and verification execute inside `tokio::task::spawn_blocking` bounded by a `tokio::sync::Semaphore` (max `4` concurrent operations) to prevent Tokio executor starvation and memory-exhaustion DoS under load.
- **Timing Side-Channel Mitigation**: Login verifies a pre-computed dummy Argon2id PHC hash when the submitted email is not found, keeping response timing uniform without disclosing account existence.
- **Account Password Policy**: `12..=128` characters (bounded upper length prevents Argon2id CPU/memory abuse), whitespace preserved as entered, all-whitespace passwords rejected, and password change rejects reuse of `current_password`.

### 4.2 JWT & Session Store
- **JWT Claims**: `sub` (User UUID), `jti` (Session `token_id` UUID), `iss` (`JWT_ISSUER`), `aud` (`JWT_AUDIENCE`), `iat`, `exp`.
- **Library Pin & Algorithm**: `jsonwebtoken 12.x` (`rust_crypto` feature, remediating **CVE-2026-25537** and avoiding `RUSTSEC-2023-0071`), strictly restricted to `Algorithm::HS256` with `Validation::leeway = 0` and required `exp`, `iss`, `aud`, and `sub` claims.
- **Validation**: Every protected request verifies JWT signature + claims **and** queries PostgreSQL `sessions` + `users` to confirm `revoked_at IS NULL`, `expires_at > NOW()`, and `users.status = 'active'`.
- **Revocation Events**: Logout (`POST /auth/logout`), individual revocation (`DELETE /auth/sessions/:id`), Account Password change (`POST /auth/change-password` revoking *all* user sessions), and Admin deactivation (`PATCH /admin/users/:id/status` revoking *all* target sessions atomically).

### 4.3 Cookies
- Session cookie `sv_session`: `HttpOnly`, `SameSite=Lax`, `Path=/api/v1`, `Max-Age` aligned to `SESSION_TTL_SECONDS`, `Secure` forced `true` unless `APP_ENV=development` and `COOKIE_SECURE=false` explicitly configured (fail-closed startup validation).

### 4.4 CSRF & Origin Validation ([ADR-0004](file:///d:/Projects/securevault/docs/decisions/0004-vite-proxy-and-hmac-csrf-transport.md))
- `GET /api/v1/auth/csrf` sets a non-HttpOnly `sv_csrf` cookie (`SameSite=Lax`, `Path=/`) containing `nonce.hmac_tag` (bound via HMAC-SHA256 to session `jti` when authenticated, or `"anon"` pre-login) and returns `{ csrfToken }`.
- `POST /api/v1/auth/login` atomically rotates `sv_csrf` to bind to the newly created session's `jti`; `POST /api/v1/auth/logout`, `POST /api/v1/auth/change-password`, and revoking the current session rotate/rebind `sv_csrf` back to `"anon"`.
- All state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) enforce:
  1. Valid `Origin` header matching `ALLOWED_ORIGIN` (rejecting mismatched or missing `Origin` with `403 ORIGIN_FORBIDDEN`, testing `SEC-09`).
  2. Matching `X-CSRF-Token` header and `sv_csrf` cookie validated in constant time (`subtle::ConstantTimeEq`) and verified against server `CSRF_HMAC_SECRET` (`SEC-08`).

---

## 5. Backend Defense-in-Depth Controls

- **Authorization**: `RequireAuth` extractor sets server-verified `{ user_id, role, jti }`. `RequireRegularUser` rejects `admin` with `403`. `RequireAdmin` rejects `user` with `403` (`SEC-03`). Cross-user `vault_items` ownership mismatch returns `404 NOT_FOUND` (`SEC-02`) to prevent ID enumeration.
- **SQL Injection Prevention**: Strict SQLx parameterized queries (`query!` / `query_as!`) + `validator` DTO input checks + PostgreSQL `CHECK` and composite FK constraints (`SEC-04`).
- **Rate Limiting (`tower_governor 0.8.0` + `rate_limited` audit logging)**:
  - **Strict Login** (`POST /api/v1/auth/login`): burst `10`, replenish `1 / 6s` per peer IP.
  - **Strict Register** (`POST /api/v1/auth/register`): burst `8`, replenish `1 / 10s` per peer IP.
  - **Sensitive Mutations** (`POST /auth/change-password`, `DELETE /auth/sessions/{id}`, `POST /vault`, `PUT /vault/re-encrypt`, `POST /activity/events`, `PATCH /admin/users/{id}/status`): burst `20`, replenish `1 / 2s` per peer IP.
  - **General API** (`/api/v1/*` remainder): burst `120`, replenish `1 / 500ms` per peer IP (`GET /health` liveness remains unthrottled).
  - **Fail-Closed Peer IP Extraction**: `ClientIpKeyExtractor` reads strictly from `ConnectInfo<SocketAddr>` (ignoring `X-Forwarded-For` / `X-Real-IP` / `Forwarded` headers) and fails closed in `production` if `ConnectInfo` is absent. Every HTTP `429 RATE_LIMITED` response preserves `Retry-After` headers and commits a `server_verified` `rate_limited` row into `audit_logs` (`SEC-05`).
  - *Limitation*: In-memory single-instance limiter; not distributed across horizontal replicas.
- **Request Body Limits**: Global `64 KiB` limit; `2 MiB` limit exclusively on `PUT /api/v1/vault/re-encrypt` (`SEC-10`).
- **Security Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on API responses.
- **Privacy-Safe Audit Logging**:
  - `audit_logs` records `event_source` (`server_verified` vs. `client_reported`).
  - Failed login attempts for unknown emails set `user_id = NULL` and `{ "reason": "invalid_credentials", "email_known": false }` without persisting the raw submitted email string (preventing accidental logging of passwords mistyped into the email field).

---

## 6. OWASP Top 10:2025 Threat Model & Mandatory Security Tests

| Threat ID | OWASP Category | Scenario Summary | Primary Mitigations | Verification IDs |
|---|---|---|---|---|
| **T1** | A01 Broken Access Control | Authenticated user alters item UUID or hits `/admin/*` | Server-derived `user_id`/`role`, composite `(vault_id, user_id)` FK, `admin` barred from `/vault*`, non-disclosing `404` | `SEC-01`, `SEC-02`, `SEC-03`, `SEC-15` |
| **T2** | A04 Cryptographic Failures | Attacker reads PostgreSQL `vault_items` or tampers ciphertext/nonce | Client AES-256-GCM + Argon2id WASM, unique 96-bit nonces, AAD binding, zero plaintext DB columns | `SEC-11`, `SEC-12`, `SEC-13`, `SEC-14` |
| **T3** | A05 Injection | Malicious SQL/payload strings sent to API inputs | SQLx parameterized queries, `validator` DTO constraints, strict `BYTEA` length bounds, safe error envelopes | `SEC-04`, `SEC-10` |
| **T4** | A07 Authentication Failures | Brute-force login, forged/revoked JWTs, CSRF, cross-origin attacks | Argon2id account hashing, `tower_governor` limits, `jsonwebtoken >= 10.3.0`, DB session revocation, `HttpOnly` cookies, HMAC CSRF, `Origin` check | `SEC-05`, `SEC-06`, `SEC-07`, `SEC-08`, `SEC-09` |

*(Finalized quantitative scoring, CIA impact, implemented mitigations, `SEC-01`–`SEC-15` mapping, `SEC-14` database evidence, and verified residual risks are documented in [OWASP_TOP10_2025_THREAT_MODEL.md](file:///d:/Projects/securevault/docs/threat-model/OWASP_TOP10_2025_THREAT_MODEL.md) and [SECURITY_VERIFICATION.md](file:///d:/Projects/securevault/docs/testing/SECURITY_VERIFICATION.md).)*

---

## 7. Known Documented Limitations

1. Client-side encryption does not defeat active browser XSS, malicious browser extensions, or endpoint malware while the vault is unlocked.
2. JavaScript memory management cannot guarantee immediate physical erasure of plaintext credentials or key bytes after locking.
3. The encrypted verification sentinel permits offline password-guessing attacks against `kdf_salt` + `encrypted_sentinel` if the `vaults` table is exfiltrated; security depends on Master Password strength and Argon2id cost.
4. Rate limiting is in-memory and single-instance only.
5. Loss of Account Password or Master Password results in permanent inability to access the account or decrypt the vault in v1.
