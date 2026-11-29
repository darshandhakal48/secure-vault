---
status: accepted
---

# Vite Same-Origin API Proxy and HMAC-Bound Double-Submit CSRF

During local development, the React SPA proxies `/api/*` through Vite (`http://localhost:5173`) to Axum (`http://localhost:3000`) over HTTP, with `COOKIE_SECURE=false` permitted only when `APP_ENV=development` (startup fails closed if disabled under `APP_ENV=production`). State-changing routes enforce strict `Origin` checking against `ALLOWED_ORIGIN` plus an HMAC-bound double-submit CSRF token (`GET /api/v1/auth/csrf` cookie + `X-CSRF-Token` header verified in constant time, bound to `jti` once authenticated).

## Considered Options

- **Direct cross-origin calls (`localhost:5173` to `localhost:3000`) with `mkcert` HTTPS**: Adds TLS trust-store setup friction across Windows browsers, Node/Playwright, and Bruno without changing the production trust model.
- **Server-side CSRF session store (`axum-csrf`)**: Requires an extra server-side session layer rather than integrating cleanly with JWT `jti` claims and stateless pre-login endpoints.
- **Vite proxy + fail-closed `COOKIE_SECURE` + HMAC-bound CSRF + strict `Origin` (chosen)**: Keeps local browser traffic same-origin while still exercising real CSRF, `HttpOnly`, `SameSite=Lax`, and `Origin` rejection checks (`SEC-08`, `SEC-09`).

## Consequences

- Axum startup configuration must explicitly reject `COOKIE_SECURE=false` whenever `APP_ENV != development`.
- Non-browser API test runners (Bruno) must fetch a CSRF token and supply matching `Origin` / `X-CSRF-Token` headers to exercise protected mutations and `SEC-09` negative cases.

