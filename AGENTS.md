# AGENTS.md — SecureVault Engineering & Agent Charter

This repository implements **SecureVault** for **CYB225 Assessment 4** — a client-side encrypted personal password manager built with **React + TypeScript + Vite** (`frontend/`), **Rust + Axum + SQLx** (`backend/`), and **PostgreSQL + SonarQube** (`infrastructure/`, `docker-compose.yml`).

## 1. Authoritative Documents

Before planning or implementing any phase, consult these project documents:

- Domain language: [GLOSSARY.md](file:///d:/Projects/securevault/GLOSSARY.md)
- Architecture Decision Records: [docs/decisions/](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)
- Project specification & acceptance criteria: [docs/PROJECT_SPECIFICATION.md](file:///d:/Projects/securevault/docs/PROJECT_SPECIFICATION.md)
- System architecture & compatibility baseline: [docs/ARCHITECTURE.md](file:///d:/Projects/securevault/docs/ARCHITECTURE.md)
- Security & cryptographic design: [docs/SECURITY_ARCHITECTURE.md](file:///d:/Projects/securevault/docs/SECURITY_ARCHITECTURE.md)
- HTTP API contract: [docs/API_CONTRACT.md](file:///d:/Projects/securevault/docs/API_CONTRACT.md)
- PostgreSQL schema & constraints: [docs/DATABASE_SCHEMA.md](file:///d:/Projects/securevault/docs/DATABASE_SCHEMA.md)
- Phase roadmap: [docs/IMPLEMENTATION_PLAN.md](file:///d:/Projects/securevault/docs/IMPLEMENTATION_PLAN.md)
- Live phase tracker: [docs/PROGRESS.md](file:///d:/Projects/securevault/docs/PROGRESS.md)

## 2. Non-Negotiable Architectural & Security Constraints

1. **Zero-knowledge vault boundary**:
   - Credential encryption/decryption and Security Health analysis happen **only** in the browser (`AES-256-GCM` via Web Crypto API; `Argon2id` via `hash-wasm` inside a Web Worker).
   - Never send, log, or persist the user's **Master Password**, derived `CryptoKey`, or plaintext **Credential** payloads to the backend or PostgreSQL.
   - Never store the Master Password or derived key in `localStorage`, `sessionStorage`, or IndexedDB.
2. **Dual password separation**:
   - **Account Password**: Sent over HTTP(S) to Axum for account login and hashed with `Argon2id` (`argon2` crate). Never used for vault encryption.
   - **Master Password**: Browser-only KDF secret for vault key derivation.
3. **Strict role & resource boundaries**:
   - Regular Users (`role = user`) own at most one `Vault` and access only their own `Vault Items`.
   - Administrators (`role = admin`) are strictly prohibited from initializing or owning a Vault (`403 Forbidden` on `/api/v1/vault*`).
   - Always derive `user_id` and `role` from the validated JWT session + database lookup. Return non-disclosing `404 Not Found` on cross-user vault item access (`SEC-02`).
4. **Authentication, sessions, and CSRF**:
   - JWTs (`jsonwebtoken >= 10.3.0` / `12.x` to avoid CVE-2026-25537) live in `HttpOnly`, `SameSite=Lax` cookies backed by revocable `sessions` rows keyed by `jti`.
   - `COOKIE_SECURE=false` is permitted **only** when `APP_ENV=development`; server startup must fail closed if `COOKIE_SECURE=false` under any non-development environment.
   - State-changing requests require valid `Origin` matching `ALLOWED_ORIGIN` and an HMAC-bound double-submit `X-CSRF-Token` verified in constant time.
5. **No out-of-scope features**:
   - No Next.js, no monorepo workspace tooling, no cloud hosting, no remote CI/CD, no email service, no account/master-password recovery, no vault sharing, no browser extension, no mobile app.

## 3. Host Environment & Tooling Baseline (Windows PowerShell)

- **OS / Shell**: Windows 10/11, PowerShell.
- **Verified host tools**: `rustc 1.100.1`, `cargo 1.100.1` (`stable-x86_64-pc-windows-msvc`), `Node v24.21.0`, `pnpm 12.10.1`, `Git 2.45.1`, `Docker 29.9.3` / `Compose v5.7.1`.
- **SonarQube note**: Windows `PATH` has `Oracle\Java\javapath` ahead of JDK 17; run SonarQube scans via the Dockerized `sonarsource/sonar-scanner-cli` container against pinned `sonarqube:26.10.0.133078-community` (which bundles `sonar-rust`) with its own dedicated `sonarqube_db` PostgreSQL service.
- **Approved stack boundaries**: Keep frontend features isolated under `frontend/src/features/*` and crypto logic isolated under `frontend/src/lib/crypto/*`. Keep backend responsibilities strictly layered (`routes -> middleware -> handlers -> services -> repositories`).

## 4. Mandatory Agent Execution Rules

1. **Strict Phase Gate**: Execute only the currently approved phase. Do not silently implement future phases. Stop and report at the end of each phase.
2. **Code Quality**: Strict TypeScript (no unnecessary `any`), centralized validation and error mapping, no duplicated logic, no dead code or fake non-functional UI controls, no `Math.random()` for security operations, no modulo bias.
3. **Truthfulness & Verification**: Never claim a test, build, migration, or scan passed unless actually executed after the final edit with observed output. Never suppress Clippy warnings or security checks silently.
4. **Documentation Sync**: Update `docs/PROGRESS.md`, `GLOSSARY.md` (pure domain concepts only), and `docs/decisions/` ADRs whenever scope, terminology, or hard-to-reverse decisions change.

