# SecureVault — Backend Foundation Architecture

**Phase:** 03 — Backend Foundation  
**Stack:** Rust + Axum 0.8 + Tokio + Tower / `tower-http 0.7`

---

## 1. Backend Architecture & Module Responsibilities

The backend lives under `backend/` and follows a strict layered layout (`routes -> middleware -> handlers -> services -> repositories`) with `#![forbid(unsafe_code)]` via `Cargo.toml` `[lints.rust]`.

| Module | Responsibility |
|---|---|
| `src/main.rs` | Binary bootstrap: loads `Settings`, initializes tracing, constructs `AppState` and router, binds `TcpListener`, runs `axum::serve` with graceful shutdown. |
| `src/app.rs` | Assembles the Axum `Router` with `AppState` and applies the ordered HTTP middleware stack. |
| `src/state.rs` | Defines shared immutable `AppState` (`Arc<Settings>` + `AppMetadata`), ready to receive future database pools and services in Phases 04–11. |
| `src/config/settings.rs` | Loads `.env`/env vars into `Settings` (`AppEnv`, bind socket, `ALLOWED_ORIGIN`, `COOKIE_SECURE`, `RUST_LOG`, body limit, timeout) with fail-closed validation. |
| `src/routes/` | `mod.rs` composes root routes (`/health`), `/api/v1` (`api.rs`), and centralized 404 fallback; `health.rs` registers health endpoints. |
| `src/handlers/health.rs` | Serves `GET /health` and `GET /api/v1/health` returning standardized envelopes without internal configuration leakage. |
| `src/middleware/` | `request_id.rs`, `logging.rs`, `security_headers.rs`, `error_envelope.rs`. |
| `src/errors/app_error.rs` | Centralized `AppError` enum mapped deterministically to HTTP status codes and sanitized JSON `ErrorEnvelope` responses. |
| `src/dto/mod.rs` | `ApiResponse<T>`, `HealthStatus`, and `ApiHealthStatus`. |
| `src/services/`, `src/repositories/`, `src/models/`, `src/utils/` | Clean extension modules populated in Phases 04–07. |

---

## 2. Application Startup Lifecycle

1. `Settings::from_env()` loads `.env` (if present) via `dotenvy` and validates all mandatory variables (`APP_ENV`, `BACKEND_HOST`, `BACKEND_PORT`, `ALLOWED_ORIGIN`, `COOKIE_SECURE`, plus optional `REQUEST_BODY_LIMIT_BYTES` and `REQUEST_TIMEOUT_SECS`). Invalid or insecure production configuration (`COOKIE_SECURE=false` when `APP_ENV != development`) exits immediately with status `1`.
2. `init_tracing()` configures `tracing_subscriber` once using `RUST_LOG` (defaulting to `securevault_backend=debug,tower_http=info` in development and `securevault_backend=info,tower_http=warn` in production).
3. `AppState::new(settings)` wraps validated configuration without creating fake database pools or stub security services.
4. `build_router(state)` builds the router and binds `TcpListener`.
5. `axum::serve(...).with_graceful_shutdown(shutdown_signal())` serves traffic until `Ctrl+C`.

---

## 3. HTTP Middleware Pipeline (Execution Order)

Incoming requests traverse outer-to-inner; outgoing responses unwind inner-to-outer:

1. **Sensitive Headers (`SetSensitiveRequestHeadersLayer` / `SetSensitiveResponseHeadersLayer`)**: Marks `Authorization`, `Cookie`, `Set-Cookie`, and `X-CSRF-Token` as sensitive so tracing/debug formatters mask their values.
2. **Request ID (`middleware/request_id.rs`)**: Accepts an incoming `x-request-id` **only** when it matches a strict 36-character canonical hyphenated UUID (`parse_valid_request_id`); invalid, oversized, or non-UUID values are ignored and replaced with a CSPRNG `Uuid::new_v4()`. Echoes `x-request-id` on every response.
3. **Structured Request Logging (`middleware/logging.rs`)**: Emits `request_id`, `method`, `path` (via `uri().path()`, omitting query strings), HTTP `status`, and `latency_ms`. Never logs headers, cookies, or request/response bodies.
4. **Defensive Response Headers (`middleware/security_headers.rs`)**: Sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and `Permissions-Policy`. Deliberately omits HSTS (local dev uses HTTP) and restrictive API CSP headers.
5. **Strict Origin CORS (`CorsLayer`)**: Allows only the exact `ALLOWED_ORIGIN` from `Settings` (never `*`), paired with Vite's same-origin `/api` proxy in local development ([ADR-0004](file:///d:/Projects/securevault/docs/decisions/0004-vite-proxy-and-hmac-csrf-transport.md)).
6. **Middleware Error Normalization (`middleware/error_envelope.rs`)**: Converts bare `413 Payload Too Large` and `408 Request Timeout` responses from Tower HTTP layers into standard JSON `ErrorEnvelope` responses.
7. **Timeout (`TimeoutLayer`)**: Aborts stalled handlers after `REQUEST_TIMEOUT_SECS` (default `30s`, validated `1..=120s`) with `408`.
8. **Request Body Limit (`RequestBodyLimitLayer`)**: Enforces `REQUEST_BODY_LIMIT_BYTES` (default `65536` / `64 KiB`, validated `1024..=10485760`) before handler buffering.

---

## 4. Error Handling & API Versioning

- **API Versioning**: Application endpoints live under `/api/v1` (`routes/api.rs`). Only `/api/v1/health` is registered in Phase 03; unimplemented routes such as `/api/v1/vault` return `404 NOT_FOUND` via the centralized fallback.
- **Health Endpoints**:
  - `GET /health` — process liveness probe (`{ status: "ok", service: "securevault-backend" }`).
  - `GET /api/v1/health` — versioned readiness probe (`{ status: "ok", service: "securevault-backend", database: "not_configured" }` until Phase 04 wires PostgreSQL).
- **Error Sanitization**: `AppError::Internal` and `AppError::Configuration` log internal details server-side via `tracing::error!` while returning `"An unexpected error occurred"` (`INTERNAL_ERROR`, `500`) to clients.

---

## 5. Graceful Shutdown

`shutdown_signal()` awaits `tokio::signal::ctrl_c()` on Windows/Unix. On signal receipt, Axum stops accepting new connections, drains active in-flight requests, and logs both shutdown initiation and completion.

---

## 6. Testing & Running on Windows (PowerShell)

Tests run cleanly in-process without Docker or PostgreSQL (`cargo test` uses `tower::ServiceExt::oneshot` and custom `Settings::from_lookup` / `tracing_subscriber` capture):

```powershell
cd backend
cargo check
cargo build
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo audit
cargo run
```

---

## 7. Unimplemented Features (Queued for Phases 04–11)

- PostgreSQL SQLx connection pool, migrations, repositories, and `seed_admin` (Phase 04)
- Authentication, Argon2id password hashing, JWT `HttpOnly` cookies, session revocation, RBAC, HMAC CSRF + `Origin` guard (Phase 05)
- Vault CRUD, re-encryption, and activity logging (Phase 07)
- Route-tier `tower_governor` rate limiting and security test suite `SEC-01`–`SEC-15` (Phase 11)

