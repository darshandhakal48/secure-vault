# SecureVault — System Architecture

## 1. Architectural Overview

SecureVault uses a layered single-repository client-server architecture designed for local development and security verification. Cryptographic confidentiality is enforced inside the browser; authentication, authorization, session revocation, rate limiting, and ciphertext persistence are enforced by the Rust Axum backend and PostgreSQL.

```mermaid
flowchart LR
    Browser["Browser (React 19 + TS + Tailwind v4)"]
    Worker["Crypto Web Worker (hash-wasm Argon2id + Web Crypto AES-256-GCM)"]
    Vite["Vite Dev Server (:5173) /api Proxy"]
    Axum["Rust Axum API (:3000) Tower + SQLx"]
    AppDB[("PostgreSQL 16 (securevault_db :5432)")]
    Sonar["SonarQube 26.10 (:9000)"]
    SonarDB[("PostgreSQL 16 (sonarqube_db)")]

    Browser <-->|"Derive key / Encrypt / Decrypt"| Worker
    Browser -->|"Same-origin HTTP + Cookies + X-CSRF-Token"| Vite
    Vite -->|"Forwarded /api/v1/*"| Axum
    Axum <-->|"Parameterized queries & TX"| AppDB
    Sonar <-->|"Metadata & scan results"| SonarDB
```

---

## 2. Repository Structure

```text
securevault/
├── AGENTS.md
├── GLOSSARY.md
├── LICENSE
├── .env.example
├── .gitignore
├── docker-compose.yml
├── README.md
├── frontend/
│   ├── src/
│   │   ├── app/          # router, providers, layouts
│   │   ├── features/     # auth, dashboard, vault, password-generator, security-health, activity, settings, admin
│   │   ├── components/   # ui (shadcn/ui), shared, layout
│   │   ├── hooks/
│   │   ├── lib/          # api, crypto (worker + AES-GCM + Argon2id), validation, utils
│   │   ├── types/
│   │   └── styles/
│   ├── tests/            # Vitest + RTL & Playwright specs
│   ├── package.json
│   └── vite.config.ts
├── backend/
│   ├── src/
│   │   ├── main.rs
│   │   ├── lib.rs
│   │   ├── bin/          # seed_admin binary
│   │   ├── config/
│   │   ├── routes/
│   │   ├── handlers/
│   │   ├── services/
│   │   ├── repositories/
│   │   ├── middleware/
│   │   ├── models/
│   │   ├── dto/
│   │   ├── errors/
│   │   └── utils/
│   ├── migrations/
│   ├── tests/
│   └── Cargo.toml
├── infrastructure/
│   ├── docker/
│   ├── sonarqube/
│   └── scripts/
└── docs/
    ├── PROJECT_SPECIFICATION.md
    ├── ARCHITECTURE.md
    ├── SECURITY_ARCHITECTURE.md
    ├── API_CONTRACT.md
    ├── DATABASE_SCHEMA.md
    ├── IMPLEMENTATION_PLAN.md
    ├── PROGRESS.md
    ├── decisions/
    ├── threat-model/
    ├── testing/
    ├── screenshots/
    └── assessment/
```

---

## 3. Trust Boundaries & Layer Responsibilities

| Layer | Trusted Inputs / Secrets | Untrusted Inputs | Core Responsibilities |
|---|---|---|---|
| **Browser (`frontend/`)** | User's unlocked `CryptoKey` in memory; plaintext `Credential` objects only while unlocked | User form inputs, URL params, localStorage preferences (`autoLockMinutes`), API payloads (verified via AES-GCM tag & Zod) | UI rendering, Argon2id Web Worker KDF, Web Crypto AES-256-GCM, local search/filter/sort, `@zxcvbn-ts` security health, auto-lock timer |
| **Backend (`backend/`)** | Env config (`JWT_SECRET`, `CSRF_HMAC_SECRET`, `DATABASE_URL`), DB rows, verified `jti` + user role from DB | HTTP headers (`Origin`, `Cookie`), request bodies, client-supplied item UUIDs, client-reported activity events | Auth, Argon2id account password hashing, JWT+session validation, RBAC & ownership enforcement, rate limiting, `BYTEA` base64 bounds validation, audit logging |
| **Database (`securevault_db`)** | Parameterized SQLx queries, `CHECK` and composite FK constraints | N/A | Durable persistence of users, hashed account passwords, KDF metadata, encrypted sentinels, encrypted `vault_items`, `sessions`, `audit_logs` |

---

## 4. Core End-to-End Flows

### 4.1 Authentication & CSRF Handshake

```mermaid
sequenceDiagram
    participant U as Browser
    participant A as Axum API
    participant DB as PostgreSQL

    U->>A: GET /api/v1/auth/csrf
    A-->>U: Set-Cookie: csrf_token=<hmac_token> + JSON { csrfToken }
    U->>A: POST /api/v1/auth/login (Origin + X-CSRF-Token + email/password)
    A->>A: Verify Origin == ALLOWED_ORIGIN & HMAC CSRF token
    A->>DB: Lookup user by normalized email
    A->>A: Verify Argon2id account password hash
    A->>DB: INSERT sessions (jti, user_id, expires_at) + audit_logs (login_success)
    A-->>U: Set-Cookie: sv_session=<JWT(sub,jti,iss,aud,exp,iat)> (HttpOnly, SameSite=Lax)
```

### 4.2 Vault Initialization & Item Creation

```mermaid
sequenceDiagram
    participant U as Browser + Web Worker
    participant A as Axum API
    participant DB as PostgreSQL

    U->>U: Generate 16B salt + derive 256-bit CryptoKey (Argon2id)
    U->>U: Encrypt 32B random sentinel (AES-GCM, 12B nonce, AAD=sentinel)
    U->>A: POST /api/v1/vault (kdf_params, kdf_salt, encrypted_sentinel, verification_nonce)
    A->>DB: Verify role='user' & insert vault (returning vault_id)
    U->>U: Generate item_id = crypto.randomUUID(), nonce = 12B CSPRNG
    U->>U: Encrypt Credential JSON with AAD="securevault:v1:item:{vault_id}:{item_id}:1"
    U->>A: POST /api/v1/vault/items (id, ciphertext, nonce, schema_version=1)
    A->>DB: Verify user owns vault & insert vault_item (409 on duplicate id)
```

---

## 5. Technical Feasibility & Dependency Compatibility Review (Phase 00)

### 5.1 Host Machine Baseline (Verified)
- **Rust**: `rustc 1.100.1`, `cargo 1.100.1` (`stable-x86_64-pc-windows-msvc`).
- **Node / pnpm**: `Node v24.21.0`, `pnpm 12.10.1`.
- **Docker**: `Docker 29.9.3`, `Docker Compose v5.7.1` (Docker Desktop installed; engine must be running from Phase 02 onward).
- **Git**: `Git 2.45.1.windows.1`.
- **Host Java conflict**: `Oracle\Java\javapath` precedes JDK 17 on Windows `PATH`, causing bare `java` invocations to error. Mitigated per decision to execute SonarScanner via Docker (`sonarsource/sonar-scanner-cli`).

### 5.2 Backend Crate Compatibility & Advisories

| Technology | Selected Line | Compatibility & Security Findings |
|---|---|---|
| **Web framework** | `axum = "0.8"` + `tokio = "1"` | Built on `http 1.x` and `tower 0.5`; natively compatible with `tower-http 0.6` (`CorsLayer`, `TraceLayer`, `SetResponseHeaderLayer`, `RequestBodyLimitLayer`). |
| **Cookies** | `axum-extra = "0.12"` (`cookie`) | `0.12` aligns with `axum 0.8` (`axum-core 0.5`); older `0.10` fails trait bounds on `axum 0.8`. |
| **Rate limiting** | `tower_governor = "0.8"` | Compatible with `axum 0.8` / `tower 0.5` / `governor 0.10`. Requires `into_make_service_with_connect_info::<SocketAddr>()` on `axum::serve`. Single-instance in-memory only. |
| **Database** | `sqlx = "0.9"` (`default-features = false`) | Supports PostgreSQL 16/17. **Risk mitigation**: SQLx `0.9` isolates MySQL RSA authentication behind an opt-in `mysql-rsa` feature (mitigating `RUSTSEC-2023-0071` on `rsa <= 0.9` seen in older setups). In Phase 04, disable default features and enable `postgres` + `runtime-tokio` + `tls-rustls-ring-webpki` + `macros` + `migrate` + `uuid` + `chrono` + `json`; verify absence of `rsa` via `cargo tree` / `cargo audit`. |
| **JWT** | `jsonwebtoken >= 10.3.0` (target `10.3+` or `12.x`) | **Critical CVE**: `jsonwebtoken < 10.3.0` (including `9.x`) is vulnerable to **CVE-2026-25537** (type-confusion claim validation bypass). Pin patched `>= 10.3.0` (if `12.x`, enable explicit `rust_crypto` or `aws_lc_rs` feature). |
| **Password hashing** | `argon2 = "0.5"` + `password-hash = "0.5"` | Standard RustCrypto Argon2id PHC hashing with `OsRng`. |
| **Validation** | `validator = "0.20"` + `axum-valid = "0.25"` | Maintained integration supporting `axum 0.8` (`Valid<Json<T>>`). |
| **Constant-time eq** | `subtle = "2"` | Used for CSRF token comparison. |

### 5.3 Frontend Package Compatibility

| Technology | Selected Line | Compatibility & Notes |
|---|---|---|
| **UI Core** | `react 19`, `typescript` (strict), `vite`, `tailwindcss v4` (`@tailwindcss/vite`), `shadcn/ui` | `shadcn/ui` supports Tailwind v4 (`@theme`) and React 19 (ref-as-prop, no `tailwind.config.js` needed). |
| **Data & Forms** | `react-router-dom` / `react-router`, `@tanstack/react-query`, `react-hook-form`, `@hookform/resolvers`, `zod` | Standard SPA state, validation, and form wiring. |
| **Argon2id WASM** | `hash-wasm` | Actively maintained; inlines WASM binary as base64 so Vite needs no extra WASM plugins; includes native TS types. Preferred over legacy `argon2-browser`. Execute inside a dedicated Web Worker (`vite` `?worker` import) so UI stays responsive. |
| **AES-256-GCM & CSPRNG** | Browser `crypto.subtle` + `crypto.getRandomValues` | Native on `http://localhost` (secure context in modern browsers) and HTTPS origins. |
| **Password Strength** | `@zxcvbn-ts/core`, `@zxcvbn-ts/language-common`, `@zxcvbn-ts/language-en` | Fully offline in-browser scoring. Note ~1 MB minified dictionary footprint; code-split / lazy-load in Vite. |
| **Testing** | `vitest`, `@testing-library/react`, `@playwright/test` | Unit/component tests produce `lcov.info` for SonarQube; Playwright verifies real browser E2E flows. |

### 5.4 Infrastructure & SonarQube Compatibility
- **PostgreSQL**: `postgres:16-alpine` for `securevault_db` and a separate `postgres:16-alpine` container for `sonarqube_db` (SonarQube `26.x` supports PostgreSQL 14–18 with UTF-8 encoding).
- **SonarQube**: Pinned `sonarqube:26.10.0.133078-community` per [ADR-0005](file:///d:/Projects/securevault/docs/decisions/0005-sonarqube-26-10-rust-pinning.md) because `26.10` bundles `sonar-rust` natively (whereas `26.11+` requires manual JAR sideloading).
- **Host/WSL2 Requirement**: SonarQube's embedded Elasticsearch requires `vm.max_map_count >= 262144` (recommended `524288`) inside Docker Desktop's WSL2 engine and >= 4 GB RAM allocated.
- **Scanner**: `sonarsource/sonar-scanner-cli` Docker container consumes host-generated `backend/clippy-report.json` (`cargo clippy --message-format=json`) and `frontend/coverage/lcov.info`.

### 5.5 Phase 01 Verification Risks to Track
1. Verify `cargo audit` passes cleanly with `sqlx 0.8` (`default-features = false`) and `jsonwebtoken >= 10.3.0` / `12.x` on Windows MSVC.
2. Verify Docker Desktop daemon starts cleanly and `sonarqube:26.10.0.133078-community` boots with `vm.max_map_count=524288` in WSL2.
3. Verify `hash-wasm` Argon2id Web Worker executes cleanly inside Vite dev, Vitest (`jsdom` / Node polyfill or browser pool), and Playwright Chromium.

