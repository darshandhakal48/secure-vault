# SecureVault — Project Specification

**Version:** 1.0  
**Academic Context:** CYB225 — Assessment 4  
**Tagline:** *Your credentials. Encrypted. Protected. Under your control.*

---

## 1. Purpose & Scope

SecureVault is a local-first, client-side encrypted personal password management web application. Users register an account, authenticate via revocable `HttpOnly` cookie sessions, initialize a private vault protected by a browser-only Master Password, and manage encrypted credentials locally in browser memory.

### Approved Scope Exclusions (v1)

The following are explicitly **out of scope** and must never be introduced:

- Account password recovery or email reset workflows (no fake forgotten-password page).
- Master password recovery or administrative vault decryption/reset backdoors.
- Team sharing, multi-user vaults, or browser extensions / mobile apps.
- Server-side credential decryption or plaintext credential search.
- Next.js, monorepo tools (Turborepo/Nx), external OAuth providers, cloud deployment, or remote CI/CD.

---

## 2. Roles & Authorization Model

Canonical role definitions are maintained in [GLOSSARY.md](file:///d:/Projects/securevault/GLOSSARY.md).

| Capability | Regular User (`user`) | Administrator (`admin`) |
|---|---|---|
| Register account (`POST /auth/register`) | Yes (assigns `user` role only) | Seeded via `seed_admin` binary only |
| Login / Logout / Inspect & revoke own sessions | Yes | Yes |
| Change own Account Password | Yes | Yes |
| Initialize & access personal Vault (`/vault*`) | Yes (max 1 vault) | **Prohibited (`403 Forbidden`)** — [ADR-0002](file:///d:/Projects/securevault/docs/decisions/0002-strict-admin-vault-isolation.md) |
| CRUD Credentials, Password Generator, Security Health | Yes (own vault only) | **Prohibited** |
| View personal Activity History (`/activity`) | Yes | Yes (own account events) |
| View Admin Dashboard, User List, Security Events | **Prohibited (`403 Forbidden`)** | Yes |
| Activate / Deactivate other User Accounts | **Prohibited (`403 Forbidden`)** | Yes (cannot deactivate self) |

---

## 3. Functional Requirements

### 3.1 Authentication & Sessions
- **Registration (`POST /api/v1/auth/register`)**: Creates a `User` with `role = 'user'`, hashes the Account Password with Argon2id, and redirects to `/login` so the user re-verifies their password before first login (mitigating unrecoverable typos).
- **Login / Logout**: Issues a revocable `Session` (`jti` stored in PostgreSQL `sessions`), sets an `HttpOnly`, `SameSite=Lax` JWT cookie, and rejects inactive accounts or revoked/expired sessions.
- **Session Management (`/app/profile`)**: Users can inspect active sessions (`GET /api/v1/auth/sessions`) and revoke individual sessions (`DELETE /api/v1/auth/sessions/:id`).
- **Account Password Change**: Requires the current Account Password, updates the Argon2id hash, and revokes **all** active sessions for the user, forcing a clean re-login.
- **CSRF & Origin Protection**: Requires an HMAC-bound `X-CSRF-Token` matching the CSRF cookie plus a validated `Origin` header on state-changing requests ([ADR-0004](file:///d:/Projects/securevault/docs/decisions/0004-vite-proxy-and-hmac-csrf-transport.md)).

### 3.2 Vault Lifecycle & Encryption
- **States**: `uninitialized` (authenticated Regular User without a Vault) → **Vault Initialization** (`/app` setup gate via `POST /api/v1/vault`) → `unlocked` ↔ `locked`.
- **Client-Side Cryptography**:
  - `Argon2id` via `hash-wasm` inside a dedicated Web Worker derives a 256-bit key imported into Web Crypto as a non-extractable `CryptoKey`.
  - Encrypted verification sentinel (`AES-256-GCM`) lets the browser validate the Master Password locally without transmitting it.
  - Each `Credential` is serialized as `schema_version = 1` JSON and encrypted with `AES-256-GCM` using a fresh 96-bit nonce and AAD bound to `vault_id`, client-generated UUIDv4 `item_id`, and `schema_version` ([ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)).
- **Auto-Lock & Manual Lock**:
  - Default inactivity auto-lock is **5 minutes**, configurable in `/app/settings` (`1`, `5`, `15`, `30` minutes) per `user_id` in `localStorage`.
  - Locking clears references to the in-memory `CryptoKey`, decrypted credential state, and sensitive form/UI state, returning `/app` to its lock screen.

### 3.3 Credential Management
- **Payload Fields (encrypted inside `ciphertext`)**: `serviceName`, `websiteUrl`, `username`, `password`, `notes` (optional), `category` (`social | work | finance | shopping | other`), `tags` (optional string array).
- **Authoritative Timestamps**: `created_at` and `updated_at` are maintained by PostgreSQL on `vault_items`.
- **Operations**: Create, retrieve, edit, delete, local search, local filter (category/tag/health), local sort, reveal/conceal password (masked by default), copy username/password (with toast feedback and best-effort clipboard timeout option).

### 3.4 Password Generator (`/app/generator` & Credential Form Drawer/Modal)
- Uses `crypto.getRandomValues()` with rejection sampling (zero modulo bias).
- Configurable length, uppercase, lowercase, numbers, and special characters; defaults to **16 characters** with all four character classes enabled.
- Live strength estimation powered locally by `@zxcvbn-ts/core` + `@zxcvbn-ts/language-en`.

### 3.5 Security Health (`/app/security`)
- Runs strictly locally over decrypted Credentials in memory:
  - **Weak**: `@zxcvbn-ts` score `< 3`.
  - **Short**: Password length `< 12` characters.
  - **Reused**: Exact password match shared across 2+ decrypted Credentials (grouped in-memory without storing hashes).
  - **Needs Review**: Union of Weak, Short, and Reused items with actionable summary counts and navigation links to edit affected Credentials.

### 3.6 Activity History (`/app/activity`)
- Unified timeline combining:
  - `server_verified` events: `login_success`, `login_failed`, `logout`, `session_revoked`, `account_password_changed`, `vault_initialized`, `vault_item_created`, `vault_item_updated`, `vault_item_deleted`, `vault_reencrypted`.
  - `client_reported` events (allowlisted via `POST /api/v1/activity/events` per [ADR-0003](file:///d:/Projects/securevault/docs/decisions/0003-client-reported-activity-endpoint.md)): `vault_unlocked`, `vault_locked_manual`, `vault_locked_auto`, visually marked as unverified client telemetry.

### 3.7 Profile, Settings, & Administration
- **`/app/profile`**: User account details (`email`, `role`, `status`, `created_at`), vault metadata summary (no secrets), and active session list with per-session revocation.
- **`/app/settings`**: Auto-lock timeout selector, Change Account Password form, and Change Master Password (`PUT /api/v1/vault/re-encrypt`) atomic re-encryption flow.
- **`/admin` (`/admin/users`, `/admin/security-events`)**: Aggregate non-sensitive statistics, searchable user table, active/inactive status toggle (atomically revoking all target sessions on deactivation and blocking self-deactivation), and filterable server-verified Security Events.

---

## 4. UI & UX Routes

### Public Routes
- `/` — Landing page (value proposition, security architecture summary, zero-knowledge guarantees).
- `/login` — Account login.
- `/register` — Account registration (clearly states no password recovery policy).
- `/security` — Cryptographic design, zero-knowledge boundaries, and documented limitations.

### Authenticated Routes
- `/app` — Overview dashboard (Vault Initialization prompt if uninitialized, Unlock screen if locked, or vault summary cards).
- `/app/vault` — Searchable/filterable credential list.
- `/app/vault/new` — Create credential page.
- `/app/vault/:id` — View/edit/delete credential page.
- `/app/generator` — Standalone password generator.
- `/app/security` — Local Security Health dashboard.
- `/app/activity` — Personal Activity History (`server_verified` vs. `client_reported`).
- `/app/settings` — Auto-lock settings, Account Password change, Master Password change.
- `/app/profile` — Account metadata, vault summary, active session inspection/revocation.
- `/admin` — Admin overview dashboard.
- `/admin/users` — User management & status toggles.
- `/admin/security-events` — Server-verified security telemetry feed.

Visual design: deep navy / near-black dark interface (`Tailwind CSS v4` + `shadcn/ui`), restrained violet primary accents, blue secondary accents, semantic emerald/amber/red states, masked passwords by default, full keyboard accessibility, and zero decorative non-functional controls.

---

## 5. Academic & Quality Deliverables (CYB225 Assessment 4)

- **Quality & Security Pipeline**: `rustfmt`, `cargo clippy`, `cargo audit`, ESLint, Prettier, `pnpm audit`, Rust unit/integration tests, Vitest + React Testing Library, Bruno API collection, Playwright E2E suite, mandatory security tests `SEC-01` through `SEC-15`, and local SonarQube Community Build (`26.10.0.133078-community`).
- **Evidence Artifacts**: Organized screenshots in `docs/screenshots/01-project-setup/` through `10-final-application/`, plus OWASP Top 10:2025 Threat Model (`T1–T4`), DevSecOps pipeline report, and exact **3,000-word** assessment report (`250 / 750 / 750 / 750 / 500`) with APA 7 references packaged under `CYB225_Assessment4_GroupNumber`.

