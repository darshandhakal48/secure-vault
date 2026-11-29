# SecureVault

**Your credentials. Encrypted. Protected. Under your control.**

SecureVault is a local-first, client-side encrypted personal password manager built for **CYB225 — Assessment 4**. Sensitive credential encryption, decryption, and local security health analysis occur strictly inside the user's browser, while the Rust Axum backend handles account authentication, revocable cookie sessions, authorization, and opaque ciphertext persistence.

> [!NOTE]
> **Current Implementation Phase:** **Phases 00–13 Complete (Assessment Ready)**.  
> All backend, PostgreSQL 16, Web Crypto/Argon2id, React 19 UI, four-tier `tower_governor` rate limiting, `SEC-01`–`SEC-15` verification (`61/61` Rust tests, `49/49` Vitest tests, `5/5` Playwright E2E, `35/35` Bruno CLI), SonarQube 26.10.0.133078 static analysis & remediation (`0` bugs, `0` vulnerabilities, `0` code smells, `0` hotspots, Quality Gate `OK`), live evidence screenshots (`docs/assessment/evidence/`), and exact `3,000`-word CYB225 report (`docs/assessment/report/`) are complete and verified. Group number and member contribution placeholders remain marked `[To Be Filled In]` for manual team completion.

---

## Architecture Summary

- **Frontend (`frontend/`)**: React 19 + TypeScript (strict mode) + Vite 8 + Tailwind CSS v4 (`@tailwindcss/vite`) + shadcn/ui-compatible component primitives, managed with `pnpm`.
- **Backend (`backend/`)**: Rust + Axum 0.8 + Tokio + Tower / `tower-http 0.7` + SQLx `0.9.1` (PostgreSQL-only), layered across `config -> routes -> middleware -> handlers -> services -> repositories -> database/models/dto/errors`.
- **Local Infrastructure (`docker-compose.yml`, `infrastructure/`)**:
  - `app_db` (`postgres:16-alpine`): Dedicated application database (`securevault_db`) accessed by a non-superuser role (`securevault_app`) on `127.0.0.1:5432`.
  - `sonarqube_db` (`postgres:16-alpine`): Isolated internal PostgreSQL instance for SonarQube (`sonarqube_db`, zero host port exposure).
  - `sonarqube` (`sonarqube:26.10.0.133078-community`): Local Community Build code-quality server on `http://localhost:9000` with bundled `sonar-rust-plugin`.
- **Documentation (`docs/`, `GLOSSARY.md`)**: Authoritative Phase 00 specifications, domain glossary, Architecture Decision Records ([docs/decisions/](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)), and infrastructure guides ([docs/infrastructure/](file:///d:/Projects/securevault/docs/infrastructure/DOCKER_SETUP.md)).

---

## Prerequisites & Verified Tool Versions (Windows 10/11 PowerShell)

| Tool | Verified Version | Purpose |
|---|---|---|
| **Windows / Shell** | Windows 10/11, PowerShell 7 | Primary development environment |
| **Rust & Cargo** | `rustc 1.100.1`, `cargo 1.100.1` (`stable-x86_64-pc-windows-msvc`) | Backend compilation, formatting, Clippy, tests |
| **`cargo-audit`** | `0.23.0` | RustSec advisory scanning on `Cargo.lock` |
| **Node.js** | `v24.21.0` | Frontend toolchain runtime |
| **pnpm** | `12.10.1` | Frontend package management & lockfile auditing |
| **Git** | `2.45.1` | Local version control |
| **Docker Desktop** | `Docker 29.9.3`, `Compose v5.7.1` (WSL2 Linux engine) | Local PostgreSQL and SonarQube containers |

---

## Repository Structure

```text
securevault/
├── .editorconfig
├── .env.example
├── .gitattributes
├── .gitignore
├── AGENTS.md
├── GLOSSARY.md
├── LICENSE
├── README.md
├── docker-compose.yml
├── backend/
│   ├── Cargo.toml
│   ├── Cargo.lock
│   ├── rustfmt.toml
│   ├── migrations/
│   │   └── 0001_initial_schema.sql
│   ├── src/
│   └── tests/
├── docs/
│   ├── PROJECT_SPECIFICATION.md
│   ├── ARCHITECTURE.md
│   ├── SECURITY_ARCHITECTURE.md
│   ├── API_CONTRACT.md
│   ├── DATABASE_SCHEMA.md
│   ├── IMPLEMENTATION_PLAN.md
│   ├── PROGRESS.md
│   ├── backend/BACKEND_FOUNDATION.md
│   ├── database/DATABASE_IMPLEMENTATION.md
│   ├── authentication/AUTHENTICATION_IMPLEMENTATION.md
│   ├── CRYPTOGRAPHY_IMPLEMENTATION.md
│   ├── VAULT_API_IMPLEMENTATION.md
│   ├── FRONTEND_FOUNDATION.md
│   ├── FRONTEND_APPLICATION.md
│   ├── testing/
│   │   ├── FULLSTACK_INTEGRATION.md
│   │   └── SECURITY_VERIFICATION.md
│   ├── threat-model/
│   │   └── OWASP_TOP10_2025_THREAT_MODEL.md
│   ├── decisions/
│   └── infrastructure/
│       ├── DOCKER_SETUP.md
│       ├── DATABASE_SETUP.md
│       ├── SONARQUBE_SETUP.md
│       └── TROUBLESHOOTING.md
├── frontend/
│   ├── components.json
│   ├── eslint.config.js
│   ├── index.html
│   ├── package.json
│   ├── pnpm-lock.yaml
│   ├── pnpm-workspace.yaml
│   ├── prettier.config.mjs
│   ├── tsconfig*.json
│   ├── vite.config.ts
│   └── src/
└── infrastructure/
    ├── bruno/securevault/
    ├── docker/postgres/init-app-role.sh
    └── scripts/
        ├── common.ps1
        ├── infra-check.ps1
        ├── infra-up.ps1
        ├── infra-down.ps1
        ├── infra-status.ps1
        ├── infra-logs.ps1
        └── infra-reset.ps1
```

---

## Environment Configuration

Copy `.env.example` to a local untracked `.env` at the repository root and replace all `REPLACE_WITH_*` placeholders:

```powershell
Copy-Item .env.example .env
```

- **Required in Phases 01–05 (Backend, DB & Auth)**: `APP_ENV`, `BACKEND_HOST`, `BACKEND_PORT`, `ALLOWED_ORIGIN`, `COOKIE_SECURE`, `RUST_LOG`, `DATABASE_URL`, `JWT_SECRET`, `JWT_ISSUER`, `JWT_AUDIENCE`, `SESSION_TTL_SECONDS`, `CSRF_HMAC_SECRET` (plus optional `REQUEST_BODY_LIMIT_BYTES`, `REQUEST_TIMEOUT_SECS`).
- **Fail-closed safety invariant**: Server startup rejects `COOKIE_SECURE=false` whenever `APP_ENV` is not `development`, rejects wildcard (`*`) or malformed `ALLOWED_ORIGIN` values, rejects placeholder/weak `< 32`-char or reused `JWT_SECRET` / `CSRF_HMAC_SECRET` values, and aborts startup if PostgreSQL connectivity or SQLx migrations fail.
- **Required in Phase 02 (Docker Infrastructure)**: `POSTGRES_IMAGE`, `POSTGRES_SUPERUSER`, `POSTGRES_SUPERUSER_PASSWORD`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`, `SONARQUBE_IMAGE`, `SONARQUBE_DB_USER`, `SONARQUBE_DB_PASSWORD`, `SONARQUBE_DB_NAME`, `SONARQUBE_PORT`.
- **Host vs. Docker networking**: Backend applications running directly on Windows use `127.0.0.1:5432` in `DATABASE_URL` (note: backend also normalizes `localhost` to `127.0.0.1` to prevent Windows IPv6 loopback timeouts against Docker's IPv4 binding); SonarQube running inside Docker connects via Compose service hostname `sonarqube_db:5432`.
- **CLI Admin Seeding (`seed_admin`)**: `ADMIN_SEED_EMAIL` and `ADMIN_SEED_PASSWORD` (`12..=128` chars) are read exclusively when running `cargo run --bin seed_admin` (never commit `.env`).

---

## Local Infrastructure (Docker Compose & PowerShell)

Make sure **Docker Desktop** is running (with ample disk space on your WSL2 disk drive), then manage the stack using the PowerShell scripts in `infrastructure/scripts/`:

```powershell
# Preflight check (Docker, .env, Compose syntax, WSL2 vm.max_map_count, ports, service status)
.\infrastructure\scripts\infra-check.ps1

# Start PostgreSQL and SonarQube, wait for DB health, and poll SonarQube readiness
.\infrastructure\scripts\infra-up.ps1

# Inspect running containers, ports, persistent volumes, and SonarQube status
.\infrastructure\scripts\infra-status.ps1

# Tail container logs without printing .env secrets
.\infrastructure\scripts\infra-logs.ps1 -Service sonarqube -Tail 100

# Stop containers cleanly while preserving persistent volumes
.\infrastructure\scripts\infra-down.ps1

# Destructive reset (prompts for exact confirmation phrase before deleting volumes)
.\infrastructure\scripts\infra-reset.ps1
```

Detailed guides: [DOCKER_SETUP.md](file:///d:/Projects/securevault/docs/infrastructure/DOCKER_SETUP.md), [DATABASE_SETUP.md](file:///d:/Projects/securevault/docs/infrastructure/DATABASE_SETUP.md), [SONARQUBE_SETUP.md](file:///d:/Projects/securevault/docs/infrastructure/SONARQUBE_SETUP.md), and [TROUBLESHOOTING.md](file:///d:/Projects/securevault/docs/infrastructure/TROUBLESHOOTING.md).

---

## Backend Installation & Startup (PowerShell)

Ensure `%USERPROFILE%\.cargo\bin` is in your PowerShell `PATH`, then seed the admin account and build/run from `backend/`:

```powershell
cd backend
cargo build
cargo run --bin seed_admin
cargo run
```

Verify both health probes and CSRF/authentication endpoints in another PowerShell session:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:3000/health
Invoke-RestMethod -Uri http://127.0.0.1:3000/api/v1/health
Invoke-RestMethod -Uri http://127.0.0.1:3000/api/v1/auth/csrf
```

See [BACKEND_FOUNDATION.md](file:///d:/Projects/securevault/docs/backend/BACKEND_FOUNDATION.md), [DATABASE_IMPLEMENTATION.md](file:///d:/Projects/securevault/docs/database/DATABASE_IMPLEMENTATION.md), [AUTHENTICATION_IMPLEMENTATION.md](file:///d:/Projects/securevault/docs/authentication/AUTHENTICATION_IMPLEMENTATION.md), and [VAULT_API_IMPLEMENTATION.md](file:///d:/Projects/securevault/docs/VAULT_API_IMPLEMENTATION.md) for architecture, migration, auth/CSRF, vault/activity API, and troubleshooting details.

---

## Frontend Installation & Startup (PowerShell)

```powershell
cd frontend
pnpm install --frozen-lockfile
pnpm dev
```

Open `http://localhost:5173` in your browser to view the SecureVault foundation shell.

---

## Formatting, Linting, Type-Checking, Build & Auditing Commands

### Backend (`backend/`)
```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo check
cargo build
cargo audit
cargo tree --depth 1
```

### Frontend (`frontend/`)
```powershell
pnpm format:check
pnpm lint
pnpm typecheck
pnpm test
pnpm test:coverage
pnpm test:e2e
pnpm build
pnpm preview
pnpm audit
```

See [CRYPTOGRAPHY_IMPLEMENTATION.md](file:///d:/Projects/securevault/docs/CRYPTOGRAPHY_IMPLEMENTATION.md) for client-side Argon2id, AES-256-GCM, AAD, key lifecycle, and Vitest details, [FRONTEND_FOUNDATION.md](file:///d:/Projects/securevault/docs/FRONTEND_FOUNDATION.md) for the frontend design system, UI primitives, API/CSRF client, providers, and router architecture, [FRONTEND_APPLICATION.md](file:///d:/Projects/securevault/docs/FRONTEND_APPLICATION.md) for interactive application workflows, and [FULLSTACK_INTEGRATION.md](file:///d:/Projects/securevault/docs/testing/FULLSTACK_INTEGRATION.md) for running the Playwright E2E suite and 35-request Bruno API collection.

---

## Known Limitations & Assessment Handover

- **Group Metadata Placeholders**: Per strict academic integrity rules, group number, member names, and individual contributions are left `[To Be Filled In]` in [CYB225_Assessment4_GroupNumber.docx](file:///d:/Projects/securevault/docs/assessment/report/CYB225_Assessment4_GroupNumber.docx) and [CYB225_Assessment4_GroupNumber.pdf](file:///d:/Projects/securevault/docs/assessment/report/CYB225_Assessment4_GroupNumber.pdf).
- **External Breach Monitoring & Timestamps**: External HIBP/k-Anonymity breach lookups are unsupported in v1, and Security Health timestamps show PostgreSQL `updated_at` as informational only without an encrypted `passwordUpdatedAt` field.
- **Documented verification notes**: Rate limiting is in-memory single-instance only (no distributed Redis quota backend in v1); `sonar-rust` skipped Clippy JSON import at multi-language repo root (`cargo clippy --all-targets --all-features -- -D warnings` executed directly at `0` warnings). See [OWASP_TOP10_2025_THREAT_MODEL.md](file:///d:/Projects/securevault/docs/threat-model/OWASP_TOP10_2025_THREAT_MODEL.md), [SECURITY_VERIFICATION.md](file:///d:/Projects/securevault/docs/testing/SECURITY_VERIFICATION.md), and [STATIC_ANALYSIS.md](file:///d:/Projects/securevault/docs/testing/STATIC_ANALYSIS.md).
