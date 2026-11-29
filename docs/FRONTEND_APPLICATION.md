# SecureVault — Frontend Application Implementation (Phase 09)

This document records the implemented **Phase 09 — Complete Frontend Application** architecture, cryptographic workflows, user journeys, security boundaries, known limitations, and verification results for **SecureVault**.

> [!NOTE]
> Phase 09 implemented all Regular User frontend workflows, and Phase 10 wired `/admin`, `/admin/users`, and `/admin/security-events` cleanly onto the new backend read endpoints ([FULLSTACK_INTEGRATION.md](file:///d:/Projects/securevault/docs/testing/FULLSTACK_INTEGRATION.md)).

---

## 1. Architecture & Layering Overview

Frontend application logic follows strict unidirectional separation:

- **Cryptographic Engine (`frontend/src/lib/crypto/`)**: Phase 06 browser cryptography (Argon2id via `hash-wasm` inside Vite Web Worker, Web Crypto `AES-256-GCM`, private `WeakMap` non-extractable `VaultKeyHandle`, AAD v1 builders, zero-bias CSPRNG password generator, and `@zxcvbn-ts 4.x` Security Health analyzer).
- **Same-Origin API & CSRF Client (`frontend/src/lib/api/`)**: `HttpOnly` cookie session transport (`credentials: 'include'`), in-memory/non-`HttpOnly` `sv_csrf` double-submit CSRF interceptor, request ID propagation, normalized `ApiClientError` handling, and global `401 Unauthorized` subscription.
- **Validation & Domain Services (`frontend/src/lib/validation/vault.ts`, `frontend/src/lib/vault/vault-service.ts`)**: Centralized Zod form schemas paired with pure orchestration functions (`initializeUserVault`, `unlockUserVault`, `createEncryptedVaultItem`, `fetchAndDecryptSingleVaultItem`, `updateEncryptedVaultItem`, `rotateMasterPasswordAndReencrypt`, and `formatVaultOperationError`).
- **UI Helpers (`frontend/src/lib/preferences.ts`, `frontend/src/lib/clipboard.ts`, `frontend/src/lib/date.ts`)**: Per-user non-secret UI preferences (`autoLockMinutes`, `clipboardClearSeconds`), permission-aware best-effort clipboard clearing, and consistent RFC 3339 timestamp formatting.
- **Providers & Hooks (`frontend/src/app/providers/`, `frontend/src/hooks/`)**:
  - `AuthProvider`: Server-backed session state (`GET /api/v1/auth/me`), `refreshSession()`, `logout()`, `clearSessionLocally()`, and typed `AuthSessionNotice` (`'expired' | 'signed_out' | 'password_changed' | 'session_revoked'`).
  - `VaultStateProvider`: Tracks `'unauthenticated' | 'not_applicable' | 'uninitialized' | 'locked' | 'unlocked'` and strictly non-extractable `VaultKeyHandle` inside React state.
  - `VaultSessionProvider`: Scopes decrypted `DecryptedVaultItem[]`, `CorruptedVaultItem[]`, client-side search/filter/sort state, preferences, busy flags, CRUD actions, atomic re-encryption, and `useVaultAutoLock` inactivity auto-locking strictly in memory keyed to `{ ownerId, handleId }`.
- **Feature Views & Routes (`frontend/src/features/`, `frontend/src/app/router/`)**: Lazy-loaded route components wrapped in `AppShell`, `ProtectedRoute`, `GuestOnlyRoute`, `RoleRoute`, and `VaultAccessGate`.

---

## 2. Implemented Routes & Screens

| Route | Component | Access Scope | Purpose |
|---|---|---|---|
| `/` | `LandingPage` | Public | Entry overview, zero-knowledge trust summary, sign-in/register navigation |
| `/security` | `SecurityArchitecturePage` | Public | Client-side cryptography, dual-password isolation, and threat model overview |
| `/login` | `LoginPage` | Guest-only | Account sign-in (`POST /api/v1/auth/login`), safe internal redirect, session expiration banner |
| `/register` | `RegisterPage` | Guest-only | Account creation (`POST /api/v1/auth/register` with email + Account Password only; redirects to `/login`) |
| `/app` | `DashboardPage` | `user` | Vault Setup (`VaultInitCard`) / Unlock (`VaultUnlockCard`) gate, unlocked metrics, recent Credentials, quick actions |
| `/app/vault` | `VaultListPage` | `user` | Local search, category filter (`social`, `work`, `finance`, `shopping`, `other`), sort, quarantined item alert/delete |
| `/app/vault/new` | `VaultCreatePage` | `user` | Client-side UUIDv4 + AAD v1 encryption + `POST /api/v1/vault/items` (accepts router state prefill from Generator without URL params) |
| `/app/vault/:id` | `VaultDetailPage` | `user` | Live re-verification (`GET /api/v1/vault/items/:id` + AES-256-GCM decrypt), reveal/hide password, copy, edit/re-encrypt, delete dialog |
| `/app/generator` | `PasswordGeneratorPage` | `user` | Rejection-sampled Web Crypto CSPRNG generator (`8..128` chars, toggles, entropy estimate, offline `@zxcvbn-ts`, send-to-vault flow) |
| `/app/security` | `SecurityHealthPage` | `user` | Offline Security Health analysis (`Weak`, `Short`, `Reused`, `Needs Review`), local fix actions, explicit unsupported breach-check notice |
| `/app/activity` | `ActivityHistoryPage` | `user` | Paginated (`limit=25`) timeline displaying `server_verified` Audit Events alongside allowlisted `client_reported` telemetry ([ADR-0003](file:///d:/Projects/securevault/docs/decisions/0003-client-reported-activity-events.md)) |
| `/app/profile` | `ProfilePage` | `user` | Account metadata, non-secret Vault KDF/version metadata summary, active/recent Sessions list, revoke confirmation |
| `/app/settings` | `SettingsPage` | `user` | Auto-lock/clipboard preferences, Manual Vault Lock, Account Password rotation (`POST /api/v1/auth/change-password`), atomic Master Password rotation (`PUT /api/v1/vault/re-encrypt`) |
| `/admin`, `/admin/users`, `/admin/security-events` | `AdminDashboardPage`, `AdminUsersPage`, `AdminSecurityEventsPage` | `admin` | Aggregate counts (`GET /api/v1/admin/dashboard`), searchable user directory & deactivation (`GET /api/v1/admin/users`, `PATCH /api/v1/admin/users/:id/status`), and `server_verified` Security Events (`GET /api/v1/admin/security-events`) wired in Phase 10 |

---

## 3. Dual-Password Lifecycle & Zero-Knowledge Flows

### Account Authentication (`LoginPage`, `RegisterPage`, `AuthProvider`)
- Registration collects strictly `email`, `password` (`12..=128` characters), and `confirmPassword` (no `name` field per backend DTO contract) and redirects cleanly to `/login` without auto-logging in, leaving `HttpOnly` session establishment explicit at sign-in.
- Login submits `POST /api/v1/auth/login` with CSRF protection (`X-CSRF-Token` + `Origin`), hydrates `GET /api/v1/auth/me`, clears any stale session notice, and redirects to a sanitized internal route matching the authenticated user's role (`getSafeRedirectTarget`).
- On `401 Unauthorized` from any non-auth endpoint (or post-password-change revocation), `subscribeUnauthorized` triggers `AuthProvider.clearSessionLocally('expired')`, immediately invokes `VaultSessionProvider`'s `clearDecryptedMemory()` cleanup, cancels pending clipboard timers, and renders `"Your Session has expired or was revoked..."` on `/login`.

### Vault Initialization (`VaultInitCard` + `initializeUserVault`)
- Requires explicit checkbox confirmation that **Master Passwords cannot be recovered**.
- Enforces `MASTER_PASSWORD_MIN_BYTES..=MASTER_PASSWORD_MAX_BYTES`, minimum `NEW_MASTER_PASSWORD_MIN_LENGTH = 12` characters, and offloads `Argon2id` (`memory_kib=65536`, `iterations=3`, `parallelism=1`, 16-byte CSPRNG salt) to the Phase 06 Vite Web Worker (`deriveVaultKeyInWorker`).
- Encrypts the 32-byte random sentinel with `AES-256-GCM` and canonical sentinel AAD (`buildSentinelAadV1`) before sending strictly `{ kdf_algorithm, kdf_params, kdf_salt, encryption_algorithm, encrypted_sentinel, verification_nonce }` to `POST /api/v1/vault`.
- Refreshes `/api/v1/auth/me`, unlocks the live in-memory `VaultKeyHandle`, and never persists or transmits the Master Password.

### Vault Unlock, Pagination & Quarantined Failures (`VaultUnlockCard` + `unlockUserVault`)
- Validates `GET /api/v1/vault` metadata (`kdf_algorithm === 'argon2id'`, approved `kdf_params` bounds, supported `key_version === 1`) and fails closed cleanly if unsupported or tampered.
- Derives the non-extractable `VaultKeyHandle` via Web Worker and locally decrypts/verifies the vault sentinel (`verifyVaultSentinel`). Wrong Master Passwords fail locally with zero error leakage and zero item fetch requests.
- Fetches encrypted items in bounded pages (`limit=500`, `offset=0, 500, ...`) via `GET /api/v1/vault/items`, decrypts each item inside an isolated `try/catch` (`decryptVaultItem`), separates valid `DecryptedVaultItem` rows from failed `CorruptedVaultItem` rows (AEAD auth tag mismatch, cross-item AAD mismatch, malformed payload) so one tampered record never exposes partial plaintext or blocks healthy entries, and reports best-effort `client_reported` `vault_unlocked` telemetry to `POST /api/v1/activity/events`.

### Vault Item CRUD (`VaultCreatePage`, `VaultListPage`, `VaultDetailPage`)
- Create generates client UUIDv4 (`crypto.randomUUID()` per [ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)), enforces canonical `CredentialPayloadV1` schema (`serviceName`, `websiteUrl`, `username`, `password`, `category` in `['social', 'work', 'finance', 'shopping', 'other']`, deduplicated `tags`, `notes`), encrypts locally with canonical Item AAD (`vaultId`, `itemId`, `schemaVersion=1`), and sends only ciphertext + fresh 12-byte nonce + `schema_version=1`.
- List search, category filtering, and sorting (`updated_desc`, `name_asc`, `category_asc`) operate strictly in browser memory over decrypted `items` with **zero** network traffic.
- Detail re-fetches and decrypts the single item live from `GET /api/v1/vault/items/:id` using its immutable UUID AAD, keeps passwords masked by default (`Reveal`/`Hide`), sanitizes clickable website URLs strictly to `http:` / `https:`, rotates the 12-byte nonce on `PUT /api/v1/vault/items/:id`, and confirms permanent deletion via Radix `AlertDialog` (`DELETE /api/v1/vault/items/:id`).

### Atomic Master Password Rotation (`SettingsPage` + `rotateMasterPasswordAndReencrypt`)
- Requires vault unlock (or prompts clearly) and enters `currentMasterPassword` + `newMasterPassword` (`>= 12` chars, distinct from current) + confirmation.
- Locally re-fetches current `vault` and all encrypted items (`GET /api/v1/vault/items`), derives the current key, verifies current sentinel, decrypts **every** item cleanly before aborting immediately if any item fails decryption, generates fresh 16-byte `kdf_salt`, derives the new key in the KDF Web Worker, creates a fresh sentinel + fresh 12-byte nonces for every item retaining each item's `id`, and commits atomically via `PUT /api/v1/vault/re-encrypt` with `expected_key_version`.
- On commit, transitions in-memory session state cleanly to the new `VaultKeyHandle` (`key_version` incremented server-side) and locks cleanly if any error interrupts before completion.

---

## 4. Security Invariants & Honest Boundaries

- **Zero-Knowledge Secret Hygiene**: Never stores JWTs, `sv_session`, Master Passwords, `CryptoKey` / `VaultKeyHandle` objects, or plaintext credentials in `localStorage`, `sessionStorage`, IndexedDB, URL query parameters, analytics, or console logs.
- **Per-User Non-Secret Preferences (`frontend/src/lib/preferences.ts`)**: Stores strictly `{ autoLockMinutes: 1 | 5 | 15 | 30, clipboardClearSeconds: 0 | 30 | 60 }` under `securevault:prefs:v1:<user_id>` (`autoLockMinutes = 5`, `clipboardClearSeconds = 30` defaults).
- **Inactivity Auto-Lock (`useVaultAutoLock`)**: Tracks `pointerdown`, `keydown`, `scroll`, `mousemove`, and `visibilitychange`; immediately clears decrypted items, zeroes search/filter UI state, destroys `VaultKeyHandle`, clears pending clipboard timers, and optionally records client telemetry `vault_locked_auto` without failing lock if offline.
- **Best-Effort Clipboard Clear (`copyWithOptionalAutoClear`)**: Copies secrets cleanly and checks `navigator.permissions.query({ name: 'clipboard-read' })` before scheduling a timer; only overwrites the clipboard if `clipboard-read` is already `'granted'` and `readText()` still matches the copied secret. Always informs the user transparently when background clearing cannot be verified.
- **Security Health Transparency (`SecurityHealthPage`)**: Computes `Weak` (`score < 3`), `Short` (`< 12`), `Reused` (`2+` identical passwords), and `Needs Review` locally offline using `@zxcvbn-ts`, explicitly labels server-recorded PostgreSQL `updated_at` timestamps informational-only (no encrypted `passwordUpdatedAt` field in v1 `CredentialPayloadV1`), and states explicitly that **External Breach Monitoring (k-Anonymity / HIBP)** is unsupported in v1.
- **Admin Isolation Boundary (`/admin/*`)**: Role guards enforce strict `403` isolation (`user` cannot visit `/admin/*`; `admin` cannot access `/app/*` per [ADR-0002](file:///d:/Projects/securevault/docs/decisions/0002-admin-prohibited-from-vault-ownership.md)). In Phase 10, `GET /api/v1/admin/dashboard`, `GET /api/v1/admin/users`, and `GET /api/v1/admin/security-events` were completed and wired into `/admin/*` with strict `server_verified`-only event separation (`ADR-0003`) and disabled self-deactivation.

---

## 5. Test Strategy & Verified Results

Phase 09 verification added 13 comprehensive feature integration tests (`tests/features/*.test.tsx`) running under `jsdom` backed by `node:crypto` Web Crypto (`subtle`) + genuine Phase 06 `hash-wasm` Argon2id KDF worker mocking and `MockSecureVaultServer` network inspection:

- [auth.test.tsx](file:///d:/Projects/securevault/frontend/tests/features/auth.test.tsx) (`4` tests): Registration validation without `name`, `409` duplicate email rejection, login success/failure/`429` handling, zero storage leakage, `401` auto-lock + expiration notice, clean logout.
- [vault-lifecycle.test.tsx](file:///d:/Projects/securevault/frontend/tests/features/vault-lifecycle.test.tsx) (`3` tests): Vault init & zero Master Password transmission check, wrong Master Password local rejection without fetching `/vault/items`, unlock -> inactivity auto-lock verification, fail-closed rejection of unsupported `key_version` or tampered vault metadata.
- [vault-crud.test.tsx](file:///d:/Projects/securevault/frontend/tests/features/vault-crud.test.tsx) (`2` tests): Full Scenario 1 & 2 end-to-end journey (Init -> Create -> Lock -> Unlock -> Client Search with 0 network requests -> Detail reveal/copy -> Edit/nonce rotation -> Delete) asserting zero plaintext in all network payloads; quarantined tampered/cross-item AAD-mismatched Vault Items (`SEC-11`) without partial plaintext leaks.
- [generator-security-settings.test.tsx](file:///d:/Projects/securevault/frontend/tests/features/generator-security-settings.test.tsx) (`4` tests): Rejection-sampled CSPRNG generator + router state transfer to `/app/vault/new` without URL leaks, offline Security Health analysis (`Weak`/`Short`/`Reused`) wiped on lock, Activity History `server_verified` vs `client_reported` distinction ([ADR-0003](file:///d:/Projects/securevault/docs/decisions/0003-client-reported-activity-events.md)), Profile session revocation, Settings preferences, Account Password update (`POST /api/v1/auth/change-password`), atomic Master Password rotation (`PUT /api/v1/vault/re-encrypt`), and `axe-core` accessibility audits on Login, Register, Password Generator, and Settings.

### Latest Verified Command Results (2026-11-29)

| Check | Scope | Result |
|---|---|---|
| Phase 09 `prettier --check` | All Phase 09 source & test paths | Exit `0` (all matched files cleanly formatted; repo-wide `pnpm format:check` exits `1` strictly on 13 pre-existing Phase 01/06 baseline files) |
| `pnpm typecheck` (`tsc -b --noEmit`) | All frontend TypeScript | Exit `0` |
| `pnpm lint` (`eslint .`) | All frontend TS/TSX files | Exit `0` (`0` errors/warnings) |
| `pnpm test:coverage` | `crypto` + `foundation` + `features` | Exit `0` — **12/12 files, 46/46 tests passed** (`83.08%` Stmts / `83.28%` Lines across coverage scope) |
| `pnpm build` (`tsc -b && vite build`) | Production client bundle | Exit `0` (`2570` modules transformed, `891ms`) |
| `pnpm audit --audit-level=moderate` | Frontend npm lockfile | Exit `0` (`No known vulnerabilities found`) |
| Backend regression (`cargo fmt`, `clippy`, `test`, `audit`) | Unchanged Rust backend + live Postgres | Exit `0` — **46/46 tests passed** (`23` unit + `23` integration), `0` Clippy warnings, `cargo audit` (`242` crates) clean |
| Live Vite proxy smoke verification | `http://localhost:5173` -> `:3000` -> PG16 | Verified end-to-end (`GET /`, `/auth/me` `401`, `/auth/csrf`, `/auth/register` `201`, `/auth/login` `200`, `/vault` `201`, `/vault/items` `201`/`200`/`DELETE`, `/activity` `200`, `/auth/logout` `200`, post-logout `401`), disposable test user cleaned up afterward |
| Visual Browser Inspection (Chrome DevTools) | `DevToolsActivePort` check | **Limited / Unavailable**: `CHROME_DEVTOOLS_PORT_PRESENT=False` (`chrome://inspect/#remote-debugging` disabled); full Playwright/Chrome E2E visual verification belongs to Phase 10 / Phase 13 |

