# SecureVault — Authentication, Account Security & Session Implementation

**Phase:** 05 — Authentication, Account Security & Session Management  
**Stack:** `argon2 0.6` (`argon2id` v19), `jsonwebtoken 12.0` (`rust_crypto`, HS256-only), `axum-extra 0.12` (`cookie 0.18.3`), `hmac 0.13`, `sha2 0.11`, `subtle 2.6`, `validator 0.21`

---

## 1. Dual-Password Boundary

SecureVault enforces strict separation between server-side account authentication and client-side vault cryptography ([docs/SECURITY_ARCHITECTURE.md](file:///d:/Projects/securevault/docs/SECURITY_ARCHITECTURE.md)):

- **Account Password**: Transmitted only to `/api/v1/auth/register`, `/api/v1/auth/login`, and `/api/v1/auth/change-password`; hashed and verified exclusively with `Argon2id` inside bounded blocking tasks and persisted as PHC digests (`$argon2id$...`) in PostgreSQL `users.password_hash`.
- **Master Password**: Never accepted, logged, or stored anywhere in the backend (browser-only starting in Phase 06).

---

## 2. Module Responsibilities

| Module | Purpose |
|---|---|
| `src/config/settings.rs` | Validates `JWT_SECRET` (`>= 32` chars, non-placeholder), `CSRF_HMAC_SECRET` (`>= 32` chars, distinct from `JWT_SECRET`), `JWT_ISSUER`, `JWT_AUDIENCE`, `SESSION_TTL_SECONDS` (`60..=86400`), fail-closed `COOKIE_SECURE`, and CLI-only `AdminSeedSettings` (`ADMIN_SEED_EMAIL`, `ADMIN_SEED_PASSWORD`). |
| `src/utils/validation.rs` | Shared email trimming/lowercasing + domain validation (`3..=254` chars) and Account Password length validation (`12..=128` chars, whitespace preserved, all-whitespace rejected). |
| `src/utils/extractors.rs` | `OptionalClientIp` (`ConnectInfo<SocketAddr>` with `None` fallback), `ValidatedJson<T>`, and `ValidatedPath<T>` converting Serde/UUID extraction failures to `400 VALIDATION_ERROR`. |
| `src/services/password.rs` | Bounded `PasswordService`: `Argon2id` (`m=19456 KiB, t=2, p=1`, 32B tag, 16B CSPRNG salt), `tokio::task::spawn_blocking` + `Semaphore(4)`, transient `Zeroizing<Vec<u8>>`, and `verify_dummy()` for unknown-email login timing equalization. |
| `src/services/jwt.rs` | `JwtService`: HS256 signing and verification (`leeway = 0`, required `exp`, `iss`, `aud`, `sub`) plus `sv_session` `HttpOnly` / `SameSite=Lax` / `Path=/api/v1` cookie builders and clearing cookies. |
| `src/services/csrf.rs` | `CsrfService`: HMAC-SHA256 `{16B nonce hex}.{32B tag hex}` double-submit tokens bound to `"anon"` or active session `jti`, verified via `subtle::ConstantTimeEq`. |
| `src/repositories/{users,sessions,audit_logs}.rs` | Parameterized SQLx PostgreSQL queries with atomic transactions for registration, session lookup (`revoked_at IS NULL`, `expires_at > NOW()`, `status = 'active'`), individual/bulk revocation, `has_vault` projection, admin upsert, and `server_verified` audit logs. |
| `src/middleware/{auth,csrf}.rs` | `AuthenticatedUser`, `RequireRegularUser`, `RequireAdmin`, `resolve_csrf_subject`, and `csrf_and_origin_guard` applied to `/api/v1/*`. |
| `src/handlers/{auth,admin}.rs` | HTTP handlers for all 8 `/api/v1/auth/*` routes and `PATCH /api/v1/admin/users/{id}/status`. |
| `src/bin/seed_admin.rs` | Standalone idempotent CLI binary (`cargo run --bin seed_admin`) creating/updating the seeded `admin` account without auto-running in `main.rs` and refusing to promote existing `user` accounts (`409`). |

---

## 3. Endpoints Implemented in Phase 05

| Method | Path | Auth | Behavior Summary |
|---|---|---|---|
| `GET` | `/api/v1/auth/csrf` | Public / Auth | Sets `sv_csrf` (`SameSite=Lax`, `Path=/`, non-`HttpOnly`) and returns `{ csrfToken }`, bound to active `jti` if authenticated or `"anon"` otherwise. |
| `POST` | `/api/v1/auth/register` | Public | Creates `role = "user"` account, logs `user_registered`, returns `201 { id, email, role }`; does **not** issue `sv_session`. |
| `POST` | `/api/v1/auth/login` | Public | Verifies Argon2id hash (running dummy hash when email missing) & `status == "active"`, returns generic `401` on all failures, inserts `sessions` row, sets `HttpOnly` `sv_session`, rotates `sv_csrf` to `jti`, logs `login_success` / privacy-safe `login_failed`. |
| `POST` | `/api/v1/auth/logout` | Auth | Revokes current `jti`, clears `sv_session`, rotates `sv_csrf` back to `"anon"`, logs `logout`. |
| `GET` | `/api/v1/auth/me` | Auth | Returns `{ id, email, role, status, has_vault, created_at }` (`has_vault` forced `false` for `admin`). |
| `GET` | `/api/v1/auth/sessions` | Auth | Lists up to 50 recent/active sessions `{ id, is_current, created_at, expires_at, revoked_at }` (never returns `token_id` or JWT). |
| `DELETE` | `/api/v1/auth/sessions/{id}` | Auth | Revokes owned session (`404` if missing or another user's), clears `sv_session` & rotates `sv_csrf` when revoking current session. |
| `POST` | `/api/v1/auth/change-password` | Auth | Verifies current password, updates Argon2id hash, atomically revokes **all** sessions for user, clears `sv_session`, rotates `sv_csrf` to `"anon"`. |
| `PATCH` | `/api/v1/admin/users/{id}/status` | Admin | Rejects non-admins (`403`) and self-modification (`403`), updates target user status (`active`/`inactive`), atomically revokes all target sessions on deactivation, logs `admin_user_status_changed`. |

---

## 4. Seed Admin & Local Verification Commands (Windows PowerShell)

Ensure Docker containers are running (`.\infrastructure\scripts\infra-up.ps1`), then from `backend/`:

```powershell
# Seed or refresh administrator credentials idempotently (reads ADMIN_SEED_* from .env)
cargo run --bin seed_admin

# Quality, security, build, and full PostgreSQL test verification
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo audit
cargo test
```

---

## 5. Known Limitations & Remaining Scope

- **Deferred to Phase 06–07**: Browser `Argon2id` / `AES-256-GCM` cryptography, `/vault*` endpoints, `/activity*` read/event endpoints, and `/admin/{dashboard,users,security-events}` read endpoints.
- **Deferred to Phase 11**: Route-tier `tower_governor` rate limiting (`RATE_LIMITED` / `SEC-05`) and full `SEC-01`–`SEC-15` verification suite documentation.

