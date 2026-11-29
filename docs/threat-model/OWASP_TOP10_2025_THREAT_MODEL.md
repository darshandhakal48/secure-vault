# SecureVault — Quantitative OWASP Top 10:2025 Threat Model

**Document Status:** Finalized in Phase 11 (Security Implementation)  
**Authoritative References:** [PROJECT_SPECIFICATION.md](file:///d:/Projects/securevault/docs/PROJECT_SPECIFICATION.md), [SECURITY_ARCHITECTURE.md](file:///d:/Projects/securevault/docs/SECURITY_ARCHITECTURE.md), [API_CONTRACT.md](file:///d:/Projects/securevault/docs/API_CONTRACT.md), [DATABASE_SCHEMA.md](file:///d:/Projects/securevault/docs/DATABASE_SCHEMA.md), [GLOSSARY.md](file:///d:/Projects/securevault/GLOSSARY.md), and ADRs `0001`–`0006`.

---

## 1. Threat Modeling Methodology & Scoring Scale

SecureVault uses a deterministic **5 × 5 Likelihood × Impact Risk Matrix** tied directly to implemented architectural controls, PostgreSQL constraints, and Phase 11 empirical verification (`SEC-01`–`SEC-15`) rather than pre-implementation assumptions.

### 1.1 Scoring Rubric

- **Likelihood (`L`, 1–5):**
  - **1 (Rare):** Requires insider infrastructure access or physical endpoint compromise.
  - **2 (Unlikely):** Requires bypassing multiple orthogonal controls or rare timing windows.
  - **3 (Moderate):** Exploitable with moderate skill if endpoint validation or rate limiting is absent.
  - **4 (Likely):** Automatable over HTTP(S) without special privileges (e.g., brute force, IDOR probing).
  - **5 (Almost Certain):** Trivial, automated exploit against exposed web endpoints or stolen static dumps.
- **Impact (`I`, 1–5):**
  - **1 (Negligible):** Minor metadata noise; no confidentiality, integrity, or service impact.
  - **2 (Low):** Limited non-sensitive metadata exposure; negligible security degradation.
  - **3 (Moderate):** Single-user session disruption, limited spam/availability degradation, or single non-vault record impact.
  - **4 (High):** Privilege escalation, single-user Account compromise, or partial Vault unavailability.
  - **5 (Critical):** Exposure of plaintext Credentials, Master Password / Encryption Key compromise, multi-tenant Vault disclosure, or full authentication/admin bypass.
- **Risk Score (`R = L × I`, 1–25):**
  - **Low (`1–5`)** · **Medium (`6–11`)** · **High (`12–19`)** · **Critical (`20–25`)**

---

## 2. Assets & Trust Boundaries

| Asset ID | Protected Asset | Primary Storage / Lifetime | Sensitivity & CIA Criticality |
|---|---|---|---|
| **A1** | Plaintext Credentials (`serviceName`, `username`, `password`, `notes`) | Browser React/Web Crypto memory while Vault is Unlocked | **Critical (`C: High, I: High`)** — must never reach backend HTTP bodies, logs, or DB |
| **A2** | Master Password & derived AES-256-GCM `VaultKeyHandle` (`CryptoKey`) | Browser volatile JS/Web Crypto `WeakMap` (`extractable: false`) | **Critical (`C: High, I: High`)** — never persisted in Web Storage, IndexedDB, or backend |
| **A3** | Account Authentication Credentials (`password_hash`) | PostgreSQL `users` table (`Argon2id` PHC string only) | **High (`C: High, I: High`)** — isolated from Vault encryption |
| **A4** | Session Identity & CSRF Binding (`sv_session` JWT, `sessions.token_id`, `sv_csrf`) | `HttpOnly` cookie (`sv_session`), non-HttpOnly HMAC cookie (`sv_csrf`), PostgreSQL `sessions` | **High (`C: High, I: High, A: Medium`)** |
| **A5** | Encrypted Vault Metadata & Ciphertext Blobs (`vaults`, `vault_items`) | PostgreSQL (`BYTEA` ciphertexts, 12-byte nonces, KDF salt/params) | **High (`I: High, A: High`)** — ciphertext confidentiality enforced client-side |
| **A6** | Administrative Governance & Audit Trail (`users.role`, `users.status`, `audit_logs`) | PostgreSQL `users` & `audit_logs` (`server_verified` vs. `client_reported`) | **High (`I: High, A: Medium`)** — drives authorization and security visibility |

### Trust Boundaries

1. **Browser Zero-Knowledge Boundary (`TB-1`):** Master Password entry, Argon2id key derivation (`hash-wasm` Web Worker), AES-256-GCM encryption/decryption, Password Generator, and `@zxcvbn-ts` Security Health analysis execute strictly inside the browser origin. Zero plaintext credential fields or Master Passwords cross HTTP to Axum (`SEC-13`).
2. **Same-Origin HTTP / CSRF Boundary (`TB-2`):** Browser requests terminate at Axum (`http://127.0.0.1:3000` in dev / strict `ALLOWED_ORIGIN` in production) with outer `tower_governor` IP rate limiting (`rate_limit_middleware`), strict `Origin` verification (`SEC-09`), HMAC-SHA256 `jti`-bound `X-CSRF-Token` validation (`SEC-08`), `64 KiB` / `2 MiB` body caps (`SEC-10`), and request timeout normalization.
3. **Database Least-Privilege Boundary (`TB-3`):** Axum connects to `postgres:16-alpine` as non-superuser `securevault_app` ([ADR-0006](file:///d:/Projects/securevault/docs/decisions/0006-non-superuser-app-db-role.md)) using parameterized SQLx queries (`SEC-04`), composite foreign keys `(vault_id, user_id)` (`SEC-02`), and check constraints.

---

## 3. Detailed Threat Scenarios, Controls & Quantitative Scoring (`T1`–`T4`)

### 3.1 `T1` — OWASP `A01:2025` Broken Access Control

- **Threat Scenario:**
  - *(T1a — Cross-User Vault Item IDOR):* Authenticated Regular User intercepts or guesses another User's Vault Item UUIDv4 and invokes `GET`/`PUT`/`DELETE /api/v1/vault/items/{id}`.
  - *(T1b — Vertical Privilege Escalation & Admin Vault Mixing):* Regular User calls `/api/v1/admin/*` endpoints, or a compromised Administrator attempts to initialize/read/mutate personal Vault data (`/api/v1/vault*`), deactivate themselves, or rely on forged `client_reported` audit events inside admin security feeds.
- **CIA Impact:**
  - **Confidentiality:** Medium-High (cross-user ciphertext/metadata enumeration or admin visibility bypass).
  - **Integrity:** High (unauthorized item deletion/overwrite, unauthorized user status changes).
  - **Availability:** High (cross-user item deletion or admin self-lockout).
- **Inherent Risk (Without Controls):** `L = 4, I = 5` → **20 (Critical)**
- **Implemented Mitigations:**
  - Server-derived identity (`AuthenticatedUser` extractor verifies HS256 JWT **and** active `sessions` + `users.status = 'active'` row in PostgreSQL; never trusts client-supplied `user_id` or `role`).
  - Strict handler role extractors (`RequireRegularUser` rejects `admin` with `403 FORBIDDEN` per [ADR-0002](file:///d:/Projects/securevault/docs/decisions/0002-strict-admin-vault-isolation.md); `RequireAdmin` rejects `user` with `403 FORBIDDEN`; admin self-status mutation blocked with `403 FORBIDDEN`).
  - Parameterized SQL queries always filter `WHERE id = $1 AND user_id = $2`, backed by PostgreSQL composite FK `(vault_id, user_id) REFERENCES vaults(id, user_id)` and unique `vaults(user_id)`. Cross-user item access returns non-disclosing `404 NOT_FOUND`.
  - Admin security feed (`GET /api/v1/admin/security-events`) filters strictly `WHERE event_source = 'server_verified'` per [ADR-0003](file:///d:/Projects/securevault/docs/decisions/0003-client-reported-activity-endpoint.md).
- **Verified Controls:** `SEC-01`, `SEC-02`, `SEC-03`, `SEC-15` (verified in [security_suite.rs](file:///d:/Projects/securevault/backend/tests/security_suite.rs), [vault_integration.rs](file:///d:/Projects/securevault/backend/tests/vault_integration.rs), [admin_integration.rs](file:///d:/Projects/securevault/backend/tests/admin_integration.rs), Playwright Scenario 5, and Bruno requests `19`, `23`, `26`, `29`, `30`).
- **Residual Risk:** `L = 1, I = 4` → **4 (Low)**
- **Residual Rationale:** Even if an attacker guesses a valid UUIDv4 item ID, SQL ownership filters and composite DB constraints block both read and write operations with non-disclosing `404`, and Vault items remain unreadable without the owner's Master Password key. Residual risk assumes no PostgreSQL superuser credential compromise or OS-level host compromise.

---

### 3.2 `T2` — OWASP `A04:2025` Cryptographic Failures

- **Threat Scenario:**
  - *(T2a — Database / Backup Exfiltration):* Attacker exfiltrates PostgreSQL tables (`users`, `vaults`, `vault_items`, `sessions`) or intercepts HTTP traffic to recover stored Credentials, Master Passwords, Account Passwords, or session JWTs.
  - *(T2b — Ciphertext Manipulation & Context Transplantation):* Attacker alters stored `ciphertext`, AES-GCM tag bytes, or `nonce`, or transplants an encrypted Vault Item's blob/nonce into another item ID or another user's Vault ([ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)).
  - *(T2c — Weak Key Derivation / Nonce Reuse):* Weak KDF parameters or CSPRNG nonce collision weaken AES-256-GCM confidentiality/authenticity.
- **CIA Impact:**
  - **Confidentiality:** Critical (plaintext credential or Master Password exposure).
  - **Integrity:** Critical (silent ciphertext corruption or cross-item substitution).
  - **Availability:** Medium (corrupted item quarantined safely via `VaultDecryptionError` rather than crashing Vault unlock).
- **Inherent Risk (Without Controls):** `L = 4, I = 5` → **20 (Critical)**
- **Implemented Mitigations:**
  - Client-only `Argon2id` (`65536 KiB`, `iterations = 3`, `parallelism = 1`, random 16-byte salt) executed inside a dedicated Web Worker (`hash-wasm`) producing a non-extractable Web Crypto `AES-256-GCM` `CryptoKey` held exclusively inside a private `WeakMap` (`frontend/src/lib/crypto/`).
  - Fresh 96-bit (`12-byte`) CSPRNG nonce generated per encryption, update, sentinel creation, and Master Password rotation (`AES-GCM` fails immediately with `DECRYPTION_FAILED` on wrong key, 1-bit ciphertext/tag/nonce modification, or AAD mismatch).
  - Canonical UTF-8 AAD binds every item to `(vault_id, client_generated_item_uuid, schema_version)` and every sentinel to `user_id` ([ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)).
  - Backend stores only `Argon2id` (`19456 KiB, t=2, p=1`) Account Password PHC hashes, opaque `BYTEA` blobs, and `sessions.token_id` UUIDs (never raw JWTs or Master Passwords). Client storage (`localStorage`, `sessionStorage`, IndexedDB) holds zero secrets.
- **Verified Controls:** `SEC-11`, `SEC-12`, `SEC-13`, `SEC-14` (verified in [aes-gcm-and-tamper.test.ts](file:///d:/Projects/securevault/frontend/tests/crypto/aes-gcm-and-tamper.test.ts), [aad-and-capabilities.test.ts](file:///d:/Projects/securevault/frontend/tests/crypto/aad-and-capabilities.test.ts), [argon2id.test.ts](file:///d:/Projects/securevault/frontend/tests/crypto/argon2id.test.ts), Playwright E2E network & Web Storage inspection, [security_suite.rs](file:///d:/Projects/securevault/backend/tests/security_suite.rs), and live `psql` database inspection).
- **Residual Risk:** `L = 2, I = 4` → **8 (Medium)**
- **Residual Rationale:** PostgreSQL compromise yields zero plaintext Credentials and zero raw JWTs. However, per [SECURITY_ARCHITECTURE.md](file:///d:/Projects/securevault/docs/SECURITY_ARCHITECTURE.md) Section 7: (1) exfiltrated `vaults.encrypted_sentinel` + `kdf_salt` permits offline guessing bounded by Master Password entropy and `Argon2id` cost (`64 MiB`, `t=3`); (2) JavaScript/DOM memory limits mean compromised browser extensions or active XSS while the Vault is unlocked could inspect unlocked plaintext in memory before auto-lock/GC.

---

### 3.3 `T3` — OWASP `A05:2025` Injection

- **Threat Scenario:**
  - *(T3a — SQL Injection):* Attacker injects SQL metacharacters/operators into auth email fields, admin user search filters (`GET /api/v1/admin/users?search=...`), event type query strings, or UUID path parameters.
  - *(T3b — Payload / Deserialization / DOM Injection):* Attacker sends unexpected JSON fields (`mass assignment`), malformed Base64/undersized nonces, weak KDF costs, oversized JSON payloads (`> 64 KiB` / `> 2 MiB` memory DoS), or malicious HTML/scripts inside stored Credential fields rendered by React.
- **CIA Impact:**
  - **Confidentiality:** Critical (arbitrary database read on SQLi or XSS session/memory theft).
  - **Integrity:** Critical (arbitrary DB mutation or corrupt KDF metadata).
  - **Availability:** High (memory exhaustion via unbounded JSON upload or query DoS).
- **Inherent Risk (Without Controls):** `L = 4, I = 5` → **20 (Critical)**
- **Implemented Mitigations:**
  - 100% parameterized PostgreSQL queries via SQLx bindings (`sqlx::query` / `query_as` / `query_scalar`, zero string-concatenated SQL). User email search uses parameterized `strpos(u.email, $1) > 0` without `LIKE` wildcard ambiguity.
  - Strict DTO deserialization (`#[serde(deny_unknown_fields)]`), `validator` checks, RFC 4648 Base64 validation, approved `argon2id` parameter floors (`memory_kib >= 65536`, `iterations >= 3`, `parallelism >= 1`), and DB `CHECK` constraints (`octet_length(ciphertext) BETWEEN 16 AND 16384`, `octet_length(nonce) = 12`).
  - Route-scoped `RequestBodyLimitLayer` enforces `64 KiB` globally and `2 MiB` exclusively on `PUT /api/v1/vault/re-encrypt` (`413 PAYLOAD_TOO_LARGE`).
  - React JSX escaping renders all Credential fields as text nodes (`dangerouslySetInnerHTML` avoided), blocking stored DOM XSS from untrusted credential payloads, plus defensive headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).
- **Verified Controls:** `SEC-04`, `SEC-10` (verified in [security_suite.rs](file:///d:/Projects/securevault/backend/tests/security_suite.rs), [vault_integration.rs](file:///d:/Projects/securevault/backend/tests/vault_integration.rs), [health_check.rs](file:///d:/Projects/securevault/backend/tests/health_check.rs), and Bruno requests `11`, `17`).
- **Residual Risk:** `L = 1, I = 3` → **3 (Low)**
- **Residual Rationale:** Parameterized SQLx queries, `deny_unknown_fields` DTO validation, DB `CHECK` constraints, and bounded bodies eliminate classical SQLi and payload-smuggling paths; React automatic text escaping prevents XSS from decrypted Vault strings assuming zero unsafe third-party dependency vulnerabilities (`0` cargo/pnpm audit advisories).

---

### 3.4 `T4` — OWASP `A07:2025` Authentication Failures

- **Threat Scenario:**
  - *(T4a — Credential Stuffing & Brute Force):* Automated high-rate guessing against `POST /api/v1/auth/login`, account creation spam against `/auth/register`, or abusive mutation floods; attempting to spoof `X-Forwarded-For` to evade IP throttling.
  - *(T4b — Token / Session Abuse):* Replaying expired, forged-secret, wrong-issuer, or `alg: none` JWTs; continuing to use stolen `sv_session` cookies after logout, single-session revocation, Account Password rotation, or Admin deactivation.
  - *(T4c — Cross-Site Request Forgery):* Malicious third-party site triggers state-changing POST/PUT/PATCH/DELETE requests using ambient `sv_session` cookies or pre-auth `"anon"` CSRF token replay across authenticated contexts.
- **CIA Impact:**
  - **Confidentiality:** High (Account takeover exposing encrypted Vault metadata and allowing subsequent brute force against Master Password sentinel).
  - **Integrity:** High (attacker can rotate Account Password, inject/delete encrypted Vault Items, or emit client activity noise).
  - **Availability:** High (brute-force Argon2id CPU saturation or attacker locking victim out by deleting items / changing Account Password).
- **Inherent Risk (Without Controls):** `L = 5, I = 4` → **20 (Critical)**
- **Implemented Mitigations:**
  - Route-tier `tower_governor` (`0.8.0`) rate limiting in [rate_limit.rs](file:///d:/Projects/securevault/backend/src/middleware/rate_limit.rs):
    - `AuthLogin`: burst `10`, replenish `1 / 6s` (`POST /api/v1/auth/login`)
    - `AuthRegister`: burst `8`, replenish `1 / 10s` (`POST /api/v1/auth/register`)
    - `SensitiveMutation`: burst `20`, replenish `1 / 2s` (`change-password`, `DELETE sessions/{id}`, `POST /vault`, `PUT /vault/re-encrypt`, `POST /activity/events`, `PATCH /admin/users/{id}/status`)
    - `GeneralApi`: burst `120`, replenish `1 / 500ms` (remaining `/api/v1/*`; root `/health` unthrottled)
  - Fail-closed `ClientIpKeyExtractor` reads `ConnectInfo<SocketAddr>` only (ignores spoofable `X-Forwarded-For` / `X-Real-IP` / `Forwarded` headers; rejects missing `ConnectInfo` in production) and logs every HTTP `429 RATE_LIMITED` as a `server_verified` `rate_limited` row in `audit_logs` surfaced on `GET /api/v1/admin/dashboard` (`rate_limit_events_24h`).
  - `Argon2id` verification gated by `tokio::sync::Semaphore(4)` + constant-time dummy verification for unknown emails + identical `401 UNAUTHORIZED` error envelope (zero email enumeration).
  - `jsonwebtoken 12.0.0` (`Algorithm::HS256` allowlist, `leeway = 0`, required `exp/iss/aud/sub`), `HttpOnly`, `SameSite=Lax`, environment-gated `Secure` cookie (`APP_ENV=production` fails closed if `COOKIE_SECURE=false`), plus PostgreSQL `sessions.revoked_at IS NULL AND expires_at > NOW() AND users.status = 'active'` validation on every authenticated request.
  - Double-submit `sv_csrf` HMAC-SHA256 token bound to session `jti` (or `"anon"` pre-login) verified in constant time (`subtle::ConstantTimeEq`) alongside strict `Origin == ALLOWED_ORIGIN` check ([ADR-0004](file:///d:/Projects/securevault/docs/decisions/0004-vite-proxy-and-hmac-csrf-transport.md)).
- **Verified Controls:** `SEC-05`, `SEC-06`, `SEC-07`, `SEC-08`, `SEC-09` (verified in [security_suite.rs](file:///d:/Projects/securevault/backend/tests/security_suite.rs), [auth_integration.rs](file:///d:/Projects/securevault/backend/tests/auth_integration.rs), Playwright Scenario 5, and Bruno requests `07`, `08`, `31`, `32`, `34`, `35`).
- **Residual Risk:** `L = 2, I = 3` → **6 (Medium)**
- **Residual Rationale:** Per-IP single-instance rate limiting stops automated brute force and preserves Argon2id server availability from a single origin IP, and revoked/forged tokens fail closed immediately. As a documented v1 limitation, an in-memory `tower_governor` store does not coordinate quotas across distributed botnet IP ranges or multiple backend replicas without an external proxy/shared store.

---

## 4. Quantitative Risk Summary Matrix

| Threat ID | OWASP Category | Inherent `L × I` (Score) | Primary Controls | Mandatory Verification IDs | Residual `L × I` (Score) | Residual Level |
|---|---|---|---|---|---|---|
| **T1** | `A01:2025` Broken Access Control | `4 × 5 = 20` (**Critical**) | Server JWT+DB auth, `RequireRegularUser`/`RequireAdmin`, SQL ownership `AND user_id`, composite `(vault_id, user_id)` FK, `404` non-disclosure, `server_verified` feed filter | `SEC-01`, `SEC-02`, `SEC-03`, `SEC-15` | `1 × 4 = 4` | **Low** |
| **T2** | `A04:2025` Cryptographic Failures | `4 × 5 = 20` (**Critical**) | Browser `Argon2id` Worker + `AES-256-GCM` non-extractable `WeakMap` handle, 96-bit CSPRNG nonces, canonical AAD, server Argon2id hashes & opaque `BYTEA` | `SEC-11`, `SEC-12`, `SEC-13`, `SEC-14` | `2 × 4 = 8` | **Medium** |
| **T3** | `A05:2025` Injection | `4 × 5 = 20` (**Critical**) | Parameterized SQLx queries, `deny_unknown_fields`, DTO & Base64 validators, DB `CHECK` constraints, `64 KiB`/`2 MiB` body caps, React auto-escaping | `SEC-04`, `SEC-10` | `1 × 3 = 3` | **Low** |
| **T4** | `A07:2025` Authentication Failures | `5 × 4 = 20` (**Critical**) | 4-tier `tower_governor` + `rate_limited` audit, fail-closed `ConnectInfo` IP extractor, `jsonwebtoken 12` HS256 + DB `jti` revocation, `HttpOnly` cookie, `Origin` + `jti`-bound HMAC CSRF | `SEC-05`, `SEC-06`, `SEC-07`, `SEC-08`, `SEC-09` | `2 × 3 = 6` | **Medium** |

---

## 5. Phase Boundaries

- **Completed in Phase 11:** Route-tier `tower_governor` rate limiting (`SEC-05`), formalized `SEC-01`–`SEC-15` verification suite (`61` Rust tests, `49` Vitest tests, `5` Playwright E2E scenarios, `35` Bruno CLI requests), live PostgreSQL `SEC-14` plaintext-absence inspection, and this finalized quantitative Threat Model.
- **Deferred to Phase 12:** Full SonarQube `26.10.0.133078-community` static analysis scan (`sonar-scanner-cli` ingesting `clippy-report.json` and `lcov.info`), issue triage, and remediation.
- **Deferred to Phase 13:** Screenshot portfolio (`docs/screenshots/01..10`), 3,000-word APA 7 report, demonstration guide, and final assessment archive.

