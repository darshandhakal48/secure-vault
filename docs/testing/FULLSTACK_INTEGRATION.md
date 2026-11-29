# SecureVault — Full-Stack Integration & Verification Guide (Phase 10)

This document details the **Phase 10 — Full-Stack Integration** deliverables, completed Administrator console wiring, automated browser Playwright E2E suite, Bruno HTTP API collection, reproducible run procedures, and scope separation ahead of **Phases 11–13**.

---

## 1. Authoritative Phase 10 Scope & Completed Unblocking Work

Per [IMPLEMENTATION_PLAN.md](file:///d:/Projects/securevault/docs/IMPLEMENTATION_PLAN.md), **Phase 10 — Full-Stack Integration** connects all UI flows to live Rust Axum + PostgreSQL 16 and verifies end-to-end journeys (including auto-lock timing, Master Password rotation, and Administrator user deactivation) via **Playwright E2E** and a **Bruno API collection**:

- **Completed Backend Admin Read Endpoints (Unblocking Phase 10)**:
  - `GET /api/v1/admin/dashboard` ([routes/admin.rs](file:///d:/Projects/securevault/backend/src/routes/admin.rs), [handlers/admin.rs](file:///d:/Projects/securevault/backend/src/handlers/admin.rs), [repositories/admin.rs](file:///d:/Projects/securevault/backend/src/repositories/admin.rs)): Parameterized aggregate metrics (`total_users`, `active_users`, `inactive_users`, `initialized_vaults`, `total_vault_items`, `failed_logins_24h`, `rate_limit_events_24h`) gated strictly by `RequireAdmin`. Note `rate_limit_events_24h` reflects real PostgreSQL `audit_logs` counts (`0` until Phase 11 wires `tower_governor`).
  - `GET /api/v1/admin/users`: Parameterized `strpos` email search, `status` filter, pagination bounds (`default=25`, `max=100`), omitting `password_hash` and encrypted items.
  - `GET /api/v1/admin/security-events`: Hardcoded SQL filter `event_source = 'server_verified'` excluding all `client_reported` lock/unlock telemetry ([ADR-0003](file:///d:/Projects/securevault/docs/decisions/0003-client-reported-activity-endpoint.md)), plus validated optional `event_type` filter.
  - Verified by [admin_integration.rs](file:///d:/Projects/securevault/backend/tests/admin_integration.rs) against live PostgreSQL.
- **Completed Frontend Admin Console**:
  - Added typed client contracts in [types.ts](file:///d:/Projects/securevault/frontend/src/lib/api/types.ts) and [admin.ts](file:///d:/Projects/securevault/frontend/src/lib/api/modules/admin.ts).
  - Implemented [AdminDashboardPage.tsx](file:///d:/Projects/securevault/frontend/src/features/admin/AdminDashboardPage.tsx), [AdminUsersPage.tsx](file:///d:/Projects/securevault/frontend/src/features/admin/AdminUsersPage.tsx), and [AdminSecurityEventsPage.tsx](file:///d:/Projects/securevault/frontend/src/features/admin/AdminSecurityEventsPage.tsx), wired in [AppRouter.tsx](file:///d:/Projects/securevault/frontend/src/app/router/AppRouter.tsx) and covered by Vitest + `axe-core` tests in [admin.test.tsx](file:///d:/Projects/securevault/frontend/tests/features/admin.test.tsx).

---

## 2. Playwright Full-Stack E2E Suite (`frontend/tests/e2e/`)

Configured via [playwright.config.ts](file:///d:/Projects/securevault/frontend/playwright.config.ts) (`Desktop Chrome`, headless Chromium) executing [securevault.spec.ts](file:///d:/Projects/securevault/frontend/tests/e2e/securevault.spec.ts) sequentially against the live stack (`http://localhost:5173` -> `http://127.0.0.1:3000` -> PostgreSQL 16):

1. **Public pages, responsive viewports & zero storage leakage**: Validates `/` and `/security` at `1280x800` and `375x812` (`scrollWidth <= innerWidth`), unauthenticated `/app` redirect, registration without a `name` field, non-disclosing login failure (`401`), `HttpOnly` `sv_session` verification (`document.cookie` absent), and empty `localStorage` / `sessionStorage`.
2. **Real Argon2id Web Worker & AES-256-GCM CRUD**: Initializes Vault via Web Worker, generates password cleanly via `/app/generator` -> `/app/vault/new` without URL leakage, creates multiple encrypted Credentials, performs zero-network local search, verifies password reveal/conceal & edit re-encryption, flags weak/short secrets locally on `/app/security`, confirms vault locks automatically on browser reload, rejects wrong Master Passwords locally, and verifies **zero** Master Passwords or plaintext credentials appear in any captured `/api/v1/*` request body.
3. **Inactivity Auto-Lock Timer**: Configures `1 minute` inactivity timeout on `/app/settings`, navigates to decrypted `/app/vault`, fast-forwards virtual clock past timeout via `page.clock`, and verifies `"Vault locked due to inactivity"`, immediate removal of decrypted Credentials from DOM, and return to `"Unlock Your Vault"`.
4. **Master Password Rotation, Activity History & Account Password Change**: Executes atomic `PUT /api/v1/vault/re-encrypt`, verifies old Master Password fails while new Master Password unlocks, inspects `Server Verified` vs `Client Reported (Unverified)` badges on `/app/activity`, updates Account Password revoking active sessions, and confirms clean re-login.
5. **Cross-User Isolation, CSRF Failure, Admin Role Isolation & Live Deactivation**: Exercises second user cross-item access (`404 NOT_FOUND`, `SEC-02`), tampered `X-CSRF-Token` rejection (`403 CSRF_INVALID`, `SEC-08`), Admin blocked from `/api/v1/vault` (`403`, [ADR-0002](file:///d:/Projects/securevault/docs/decisions/0002-strict-admin-vault-isolation.md)), Admin dashboard/user search/security events (`vault_unlocked` absent), and live User deactivation immediately revoking Alice's active session (`401`).

### Reproducible Execution (PowerShell)

```powershell
# 1. Ensure local Docker infrastructure (app_db) is healthy
.\infrastructure\scripts\infra-up.ps1

# 2. Seed deterministic local admin and start Rust backend (port 3000)
cd backend
cargo run --bin seed_admin
cargo run

# 3. In a second shell, run Playwright E2E (supply admin credentials & unique run ID via env, or test regular flows only)
cd frontend
$env:ADMIN_SEED_EMAIL = 'admin@securevault.local'
$env:ADMIN_SEED_PASSWORD = '<your-env-admin-password>'
$env:E2E_RUN_ID = 'manual-e2e'
pnpm test:e2e
```

*(Note: After manual runs, clean up `e2e_manual-e2e_%@example.com` rows rather than running `infra-reset.ps1` if preserving existing local data.)*

---

## 3. Bruno API Collection (`infrastructure/bruno/securevault/`)

A 35-request standalone HTTP integration collection organized cleanly for Bruno GUI or CLI (`@usebruno/cli`) covering:
- Requests `01`–`06`: System `/health` liveness, `/api/v1/health` DB readiness, unauthenticated `401`, CSRF initialization, Regular User registration (`201`, no `sv_session`), login (`200`, `HttpOnly` cookie + rotated CSRF).
- Requests `07`–`15`: Negative `Origin` (`403 ORIGIN_FORBIDDEN`, `SEC-09`) and `X-CSRF-Token` (`403 CSRF_INVALID`, `SEC-08`) checks, Vault Init (`201`), client UUIDv4 Item creation (`201`), malformed payload/oversized-schema rejection (`400`, `VALIDATION_ERROR`), Item listing (`200`) & update (`200`), stale `expected_key_version` rejection (`409 CONFLICT`), and atomic `/vault/re-encrypt` (`key_version = 2`).
- Requests `16`–`23`: Allowlisted `POST /api/v1/activity/events` (`201`), disallowed event rejection (`400`), mixed activity feed (`200`), Regular User `403` on `/admin/dashboard` (`SEC-03`), second user Bob registration/login, and Bob attempting Alice's Vault Item ID (`404 NOT_FOUND`, `SEC-02`).
- Requests `24`–`35`: Admin login, Admin `403` on `/api/v1/vault` (ADR-0002), `/admin/dashboard` counts, `/admin/users` search asserting absent `password_hash`, `/admin/security-events` excluding `client_reported` `vault_unlocked`, self-deactivation `403`, Bob deactivation atomically revoking active session (`401` verified immediately), Alice cleanup item delete, logout, and post-logout `401`.

### Running Bruno CLI Without Altering `frontend/pnpm-lock.yaml`

```powershell
cd infrastructure\bruno\securevault
pnpm --package=@usebruno/cli dlx bru run -r --env local --disable-cookies --reporter-skip-all-headers --reporter-skip-body --env-var "runId=manual-bru" --env-var "adminEmail=admin@securevault.local" --env-var "adminPassword=<your-env-admin-password>"
```

---

## 4. Documented Phase Boundaries (Phases 11–13)

The following items defined in [IMPLEMENTATION_PLAN.md](file:///d:/Projects/securevault/docs/IMPLEMENTATION_PLAN.md) remain scheduled for Phases 11–13 and were intentionally **not** merged prematurely into Phase 10:
- **Phase 11 (Security Implementation)**: Route-tier `tower_governor` rate limiting (`SEC-05`), finalized `SEC-01`–`SEC-15` verification artifact, PostgreSQL table inspection evidence (`SEC-14`), and quantitative Threat Model (`docs/threat-model/`).
- **Phase 12 (Static Analysis & Remediation)**: SonarQube `sonar-project.properties` setup, `cargo clippy --message-format=json` + Vitest `lcov.info` ingestion via `sonarsource/sonar-scanner-cli` against SonarQube `26.10.0.133078`, issue triage, and remediation (note: Phase 10 verified the `sonarqube:26.10.0.133078-community` container boots `UP` on `http://127.0.0.1:9000` with `sonar-rust-plugin-1.8.1.3395.jar` bundled).
- **Phase 13 (Documentation & Submission)**: Screenshot portfolio (`docs/screenshots/01`–`10`) and the 3,000-word APA 7 assessment report + submission archive.

