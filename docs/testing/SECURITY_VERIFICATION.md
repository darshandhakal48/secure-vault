# SecureVault — Security Verification Matrix & Evidence (`SEC-01`–`SEC-15`)

**Phase 11 Authoritative Verification Record**  
This document maps every mandatory security verification requirement (`SEC-01` through `SEC-15`) in [SECURITY_ARCHITECTURE.md](file:///d:/Projects/securevault/docs/SECURITY_ARCHITECTURE.md) and [API_CONTRACT.md](file:///d:/Projects/securevault/docs/API_CONTRACT.md) to its concrete code controls, automated test cases, and observed live execution evidence.

> [!NOTE]
> **Phase 11 Scope Gate Clarification:** While generic 11-phase assessment templates sometimes label Phase 11 as "Final Assessment Deliverables", SecureVault's approved [IMPLEMENTATION_PLAN.md](file:///d:/Projects/securevault/docs/IMPLEMENTATION_PLAN.md) divides final work across **Phase 11 (Security Implementation)**, **Phase 12 (Static Analysis & Remediation — SonarQube 26.10)**, and **Phase 13 (Documentation & Submission — 3,000-word report, screenshots `01..10`, final zip)**. All implementation and testing below strictly execute approved Phase 11 and stop cleanly before Phase 12.

---

## 1. Route-Tier `tower_governor` Rate Limiting Configuration

Implemented in [rate_limit.rs](file:///d:/Projects/securevault/backend/src/middleware/rate_limit.rs) and mounted at the outer boundary of `/api/v1` in [api.rs](file:///d:/Projects/securevault/backend/src/routes/api.rs):

| Tier | Enum Variant | Covered Routes | Default Burst | Replenish Interval | Audit & Headers |
|---|---|---|---|---|---|
| **Strict Login** | `AuthLogin` | `POST /api/v1/auth/login` | `10` | `1 / 6s` | `X-RateLimit-Limit`, `X-RateLimit-Remaining`; `429 RATE_LIMITED` + `Retry-After` + `audit_logs.rate_limited` |
| **Strict Register** | `AuthRegister` | `POST /api/v1/auth/register` | `8` | `1 / 10s` | Same as above |
| **Sensitive Mutations** | `SensitiveMutation` | `POST /auth/change-password`, `DELETE /auth/sessions/{id}`, `POST /vault`, `PUT /vault/re-encrypt`, `POST /activity/events`, `PATCH /admin/users/{id}/status` | `20` | `1 / 2s` | Same as above |
| **General API** | `GeneralApi` | Remaining `/api/v1/*` routes | `120` | `1 / 500ms` | Same as above |
| **Unthrottled** | `None` | `GET /health` (root liveness probe) | Unlimited | N/A | Process health stays reachable under load |

- **IP Identity Invariant:** `ClientIpKeyExtractor` extracts strictly from `ConnectInfo<SocketAddr>` (provided by `into_make_service_with_connect_info::<SocketAddr>()` in [main.rs](file:///d:/Projects/securevault/backend/src/main.rs)) and ignores spoofable `X-Forwarded-For`, `X-Real-IP`, and `Forwarded` headers. Missing `ConnectInfo` falls back to `127.0.0.1` **only** under `APP_ENV=development` (`oneshot()` harnesses) and fails closed under `APP_ENV=production`.
- **Server Audit Recording:** Every HTTP `429` awaits `record_server_event_best_effort` in [audit_logs.rs](file:///d:/Projects/securevault/backend/src/repositories/audit_logs.rs) to commit `event_source = 'server_verified', event_type = 'rate_limited'` (`{ tier, method, path }`) synchronously before returning the response, ensuring `GET /api/v1/admin/dashboard` (`rate_limit_events_24h`) and `GET /api/v1/admin/security-events` reflect hits immediately without DB-read amplification during floods.

---

## 2. Complete `SEC-01`–`SEC-15` Verification Matrix

| ID | Control Requirement | Enforcing Code Location(s) | Automated Test Verification |
|---|---|---|---|
| **SEC-01** | Unauthenticated requests to protected endpoints rejected (`401`) | [middleware/auth.rs](file:///d:/Projects/securevault/backend/src/middleware/auth.rs) (`AuthenticatedUser`) | `security_suite::sec_01_unauthenticated_requests_rejected_across_protected_endpoints`, Bruno `03` |
| **SEC-02** | Cross-user Vault Item access returns non-disclosing `404` | [repositories/vault_items.rs](file:///d:/Projects/securevault/backend/src/repositories/vault_items.rs), `0001_initial_schema.sql` composite FK `(vault_id, user_id)` | `security_suite::sec_02_cross_user_vault_item_idor_returns_non_disclosing_404`, `vault_integration::owasp_a01_cross_user_isolation_and_admin_prohibition`, Playwright Scenario 5, Bruno `23` |
| **SEC-03** | Role boundaries enforce `user` vs `admin` & self-deactivation lock (`403`) | [middleware/auth.rs](file:///d:/Projects/securevault/backend/src/middleware/auth.rs) (`RequireRegularUser`, `RequireAdmin`), [services/admin.rs](file:///d:/Projects/securevault/backend/src/services/admin.rs) | `security_suite::sec_03_rbac_blocks_user_from_admin_and_admin_from_vault_and_self_deactivation`, `admin_integration::admin_endpoints_enforce_role_isolation_dashboard_users_events_and_deactivation`, `auth_integration::seed_admin_role_guards_status_revocation_and_client_ip_audit_work_end_to_end`, `admin.test.tsx`, Playwright Scenario 5, Bruno `19`, `26`, `30` |
| **SEC-04** | SQL injection strings & malformed DTO inputs rejected cleanly | SQLx parameterized queries (`repositories/*`), [utils/validation.rs](file:///d:/Projects/securevault/backend/src/utils/validation.rs), `deny_unknown_fields` | `security_suite::sec_04_sql_injection_and_malformed_inputs_safely_rejected`, `vault_integration::owasp_a04_a05_payload_validation_sqli_unexpected_fields_and_body_limits`, Bruno `11`, `17` |
| **SEC-05** | 4-tier `tower_governor` returns `429 RATE_LIMITED` + `Retry-After` + server audit log | [middleware/rate_limit.rs](file:///d:/Projects/securevault/backend/src/middleware/rate_limit.rs), [routes/api.rs](file:///d:/Projects/securevault/backend/src/routes/api.rs) | `rate_limit::tests::*` (unit), `security_suite::sec_05_tiered_rate_limiting_enforces_429_headers_ignores_xff_and_records_server_events`, `security_suite::sec_05_default_login_quota_throttles_after_burst`, `auth.test.tsx` (`429` UI handling) |
| **SEC-06** | Expired, forged, `alg: none`, wrong-issuer, and inactive-user JWTs rejected (`401`) | [services/jwt.rs](file:///d:/Projects/securevault/backend/src/services/jwt.rs), [middleware/auth.rs](file:///d:/Projects/securevault/backend/src/middleware/auth.rs) | `jwt::tests::rejects_expired_wrong_secret_wrong_issuer_and_alg_none_tokens`, `security_suite::sec_06_forged_expired_alg_none_and_inactive_jwts_rejected`, `auth_integration` |
| **SEC-07** | Session revocation (logout, single revoke, password change, admin deactivation) rejects `jti` immediately (`401`) | [repositories/sessions.rs](file:///d:/Projects/securevault/backend/src/repositories/sessions.rs), [services/auth.rs](file:///d:/Projects/securevault/backend/src/services/auth.rs), [services/admin.rs](file:///d:/Projects/securevault/backend/src/services/admin.rs) | `security_suite::sec_07_revoked_sessions_rejected_after_logout_revocation_and_password_change`, `auth_integration::session_listing_individual_revocation_logout_expiry_and_password_change_revoke_correctly`, Playwright Scenario 5, Bruno `31`, `32`, `34`, `35` |
| **SEC-08** | Constant-time `jti`-bound HMAC `X-CSRF-Token` validation (`403 CSRF_INVALID`) | [middleware/csrf.rs](file:///d:/Projects/securevault/backend/src/middleware/csrf.rs), [services/csrf.rs](file:///d:/Projects/securevault/backend/src/services/csrf.rs) | `csrf::tests::issues_verifies_and_enforces_subject_binding`, `auth_integration::csrf_and_origin_guard_enforce_sec08_and_sec09`, `security_suite::sec_08_and_sec_09_csrf_binding_and_origin_enforcement`, Playwright Scenario 5, Bruno `08` |
| **SEC-09** | Strict `Origin == ALLOWED_ORIGIN` enforcement (`403 ORIGIN_FORBIDDEN`) | [middleware/csrf.rs](file:///d:/Projects/securevault/backend/src/middleware/csrf.rs) | `auth_integration::csrf_and_origin_guard_enforce_sec08_and_sec09`, `security_suite::sec_08_and_sec_09_csrf_binding_and_origin_enforcement`, Bruno `07` |
| **SEC-10** | Request body caps enforce `64 KiB` global & `2 MiB` `/vault/re-encrypt` (`413 PAYLOAD_TOO_LARGE`) | [routes/api.rs](file:///d:/Projects/securevault/backend/src/routes/api.rs), [routes/vault.rs](file:///d:/Projects/securevault/backend/src/routes/vault.rs), [middleware/error_envelope.rs](file:///d:/Projects/securevault/backend/src/middleware/error_envelope.rs) | `health_check::oversized_request_returns_json_payload_too_large_envelope`, `vault_integration::owasp_a07_auth_csrf_and_atomic_reencryption_with_2mib_allowance`, `security_suite::sec_10_request_body_limits_enforce_64kib_and_2mib_boundaries` |
| **SEC-11** | Wrong key, flipped ciphertext/tag/nonce bit, and cross-item/vault AAD transplantation fail cleanly (`DECRYPTION_FAILED`) | [decryption.ts](file:///d:/Projects/securevault/frontend/src/lib/crypto/decryption.ts), [aad.ts](file:///d:/Projects/securevault/frontend/src/lib/crypto/aad.ts) | `aes-gcm-and-tamper.test.ts` (4 tests), `aad-and-capabilities.test.ts` (`rejects cross-item and cross-vault ciphertext transplantation`) |
| **SEC-12** | Fresh 96-bit (`12-byte`) CSPRNG nonce generated per encryption, update, and re-encrypt | [encryption.ts](file:///d:/Projects/securevault/frontend/src/lib/crypto/encryption.ts), `crypto.getRandomValues` | `aes-gcm-and-tamper.test.ts` (`Nonces unique across 100 consecutive encryptions`), `vault-crud.test.tsx`, `vault-lifecycle.test.tsx`, Playwright Scenario 2 & 4 |
| **SEC-13** | Browser-only Argon2id KDF; Master Password / `CryptoKey` / plaintext never transmitted or stored in Web Storage | [kdf.worker.ts](file:///d:/Projects/securevault/frontend/src/lib/crypto/kdf.worker.ts), [key-management.ts](file:///d:/Projects/securevault/frontend/src/lib/crypto/key-management.ts) | `argon2id.test.ts` (6 tests), `auth_integration::auth_flows_never_log_passwords_tokens_hashes_or_secrets`, Playwright Scenarios 1, 2, 3, 4 (inspects network traffic + confirms `localStorage`/`sessionStorage` empty + key memory wiped on auto-lock) |
| **SEC-14** | Live PostgreSQL stores zero plaintext Passwords, Master Passwords, raw JWTs, or plaintext Credentials | [repositories/users.rs](file:///d:/Projects/securevault/backend/src/repositories/users.rs), [repositories/vaults.rs](file:///d:/Projects/securevault/backend/src/repositories/vaults.rs), [repositories/vault_items.rs](file:///d:/Projects/securevault/backend/src/repositories/vault_items.rs) | `security_suite::sec_14_postgresql_persists_no_plaintext_passwords_jwts_or_credentials` + verbatim `psql` inspection against live `securevault_app_db` (Section 3 below) |
| **SEC-15** | Admin security feed excludes `client_reported` events & enforces server-verified isolation | [repositories/admin.rs](file:///d:/Projects/securevault/backend/src/repositories/admin.rs) (`WHERE event_source = 'server_verified'`) | `security_suite::sec_15_admin_security_events_exclude_client_reported_events`, `admin_integration`, `admin.test.tsx`, Bruno `29` |

---

## 3. Verbatim Live Verification Evidence (`2026-11-29`)

### 3.1 Live PostgreSQL `SEC-14` Inspection (`securevault_app_db`)

Executed immediately after running the live Chromium Playwright E2E flow (`argon2id` + `AES-256-GCM` browser operations against Axum + `postgres:16-alpine`):

```text
=== PG ROLES (Non-Superuser Verification) ===
     rolname     | rolsuper | rolcreaterole | rolcreatedb | rolcanlogin 
-----------------+----------+---------------+-------------+-------------
 securevault_app | f        | f             | f           | t
(1 row)

=== TABLE SCHEMAS (sessions & vault_items) ===
Table "public.sessions": id (uuid), user_id (uuid), token_id (uuid UNIQUE), expires_at, revoked_at, created_at
  (Zero JWT string column persisted)

Table "public.vault_items": id (uuid), vault_id (uuid), user_id (uuid), ciphertext (bytea 16..16384),
  nonce (bytea = 12), schema_version (int >= 1), FK (vault_id, user_id) -> vaults(id, user_id)

=== USERS (Argon2id PHC Only, Zero Plaintext Passwords) ===
  role=user/admin, hash_prefix='$argon2id$v=', hash_len=97, is_argon2id=t (8/8 inspected rows)

=== VAULT_ITEMS (Opaque AES-256-GCM Ciphertext BYTEA Only) ===
  f25352de-7420-498f-bc5b-f69a6b3ee035 | ct_bytes=125 | nonce_bytes=12 | ct_hex_prefix=aea24dea... | no_plaintext_markers=t
  d078b20d-d7c4-41ba-831e-bfe48d332f9b | ct_bytes=261 | nonce_bytes=12 | ct_hex_prefix=37e8c912... | no_plaintext_markers=t
```

### 3.2 Full Verification Pipeline Results

- **Backend formatting, lint & vulnerability audit (`backend/`):**
  - `cargo fmt --check`: exited `0`
  - `cargo clippy --all-targets -- -D warnings`: exited `0` (`0` warnings)
  - `cargo audit`: `0` vulnerabilities across `272` `Cargo.lock` dependencies (trimmed unused `tonic` feature from `tower_governor 0.8.0`)
- **Backend test suite (`cargo test` against live `app_db`):** **61/61 passed (`0` failed)**
  - Unit tests (`src/lib.rs`): `25/25`
  - `security_suite.rs`: `12/12` (`SEC-01`..`SEC-10`, `SEC-14`, `SEC-15`)
  - `health_check.rs`: `8/8`
  - `auth_integration.rs`: `6/6`
  - `vault_integration.rs`: `5/5`
  - `database_integration.rs`: `4/4`
  - `admin_integration.rs`: `1/1`
- **Frontend tests & audits (`frontend/`):**
  - `pnpm test` (`vitest run`): **13/13 test files, 49/49 tests passed**
  - `pnpm lint`, `pnpm typecheck`, `pnpm build` (`1.13s`), `pnpm audit`: all exited `0` (`No known vulnerabilities found`)
- **Live End-to-End Suites (with `tower_governor` enabled):**
  - `pnpm exec playwright test` (`Chromium`, `ADMIN_SEED_*` supplied): **5/5 scenarios passed** (`0` skipped)
  - Bruno CLI (`@usebruno/cli@4.4.0 --disable-cookies`): **35/35 requests passed** (`7835ms`)

