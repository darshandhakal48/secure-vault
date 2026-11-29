# SecureVault — Frontend Foundation (Phase 08)

**Phase:** 08 — Frontend Foundation  
**Implemented:** 2026-11-29  
**Status:** Completed (with documented limitations)

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Directory Organization](#2-directory-organization)
3. [Design System & Tokens](#3-design-system--tokens)
4. [Routing Architecture & Guards](#4-routing-architecture--guards)
5. [Application Layouts & Navigation](#5-application-layouts--navigation)
6. [UI Component Inventory](#6-ui-component-inventory)
7. [Form Infrastructure & Shared Validation](#7-form-infrastructure--shared-validation)
8. [Feedback Components](#8-feedback-components)
9. [API Client & CSRF Synchronization](#9-api-client--csrf-synchronization)
10. [Authentication & Vault State Providers](#10-authentication--vault-state-providers)
11. [Accessibility & Automated Testing](#11-accessibility--automated-testing)
12. [Known Limitations & Deferred Scope](#12-known-limitations--deferred-scope)

---

## 1. Architecture Overview

Phase 08 establishes the frontend structural foundation for SecureVault on top of the Phase 01 scaffold (React `19.3.1`, TypeScript strict mode `~6.0.3`, Vite `8.4.0`, Tailwind CSS v4 `4.3.5`) and the Phase 06 browser cryptographic engine (`frontend/src/lib/crypto/`).

Core deliverables:

- **Tailwind CSS v4 dark navy + violet design system** (`src/styles/globals.css`) with semantic surface, text, border, status, typography, radius, layout, and `prefers-reduced-motion` tokens.
- **21 reusable UI primitives** under `src/components/ui/` built over `radix-ui` (`~1.8.1`), `class-variance-authority`, `lucide-react`, and `tailwind-merge`.
- **Form and feedback infrastructure** under `src/components/forms/` and `src/components/feedback/` (`react-hook-form` + `@hookform/resolvers` + `zod` v4 + `sonner`).
- **Centralized same-origin API client and CSRF interceptor** under `src/lib/api/` aligned with the Phase 03/04/05/07 backend contract (`/health`, `/api/v1/health`, `/api/v1/auth/*`, `/api/v1/vault*`, `/api/v1/activity*`, and `PATCH /api/v1/admin/users/:id/status`).
- **Server-backed `AuthProvider` and in-memory `VaultStateProvider`** under `src/app/providers/`, preserving dual-password separation and zero persistence of secrets or tokens in `localStorage`, `sessionStorage`, or IndexedDB.
- **Three layouts (`PublicLayout`, `PublicAuthLayout`, `AppShell`)** and **centralized route registry & guards** (`src/app/router/`) separating public, guest-only, Regular User (`/app/*`), and Administrator (`/admin/*`) views.
- **Structural placeholder pages** under `src/features/public/`, `src/features/auth/`, and `src/features/placeholders/` so routing, guards, layouts, and accessibility can be verified prior to Phase 09 feature implementation.

---

## 2. Directory Organization

```text
frontend/
├── index.html
├── package.json
├── tsconfig.app.json
├── tsconfig.test.json
├── vite.config.ts
├── vitest.config.ts
├── src/
│   ├── App.tsx
│   ├── main.tsx
│   ├── vite-env.d.ts
│   ├── app/
│   │   ├── layouts/
│   │   │   ├── AppShell.tsx
│   │   │   ├── PublicAuthLayout.tsx
│   │   │   ├── PublicLayout.tsx
│   │   │   └── index.ts
│   │   ├── providers/
│   │   │   ├── AuthProvider.tsx
│   │   │   ├── VaultStateProvider.tsx
│   │   │   ├── auth-context.ts
│   │   │   ├── vault-state-context.ts
│   │   │   └── index.ts
│   │   └── router/
│   │       ├── AppRouter.tsx
│   │       ├── guards.tsx
│   │       ├── route-config.ts
│   │       └── index.ts
│   ├── components/
│   │   ├── feedback/
│   │   │   ├── empty-state.tsx
│   │   │   ├── error-boundary.tsx
│   │   │   ├── error-state.tsx
│   │   │   ├── loading-state.tsx
│   │   │   ├── notify.ts
│   │   │   ├── toast.tsx
│   │   │   └── index.ts
│   │   ├── forms/
│   │   │   ├── controlled-fields.tsx
│   │   │   ├── form-error.tsx
│   │   │   ├── form-field.tsx
│   │   │   └── index.ts
│   │   ├── navigation/
│   │   │   ├── BrandMark.tsx
│   │   │   ├── SidebarNav.tsx
│   │   │   ├── TopBar.tsx
│   │   │   └── index.ts
│   │   └── ui/                      # 21 UI primitive modules + button-variants.ts + index.ts
│   ├── features/
│   │   ├── auth/
│   │   │   └── AuthPlaceholderPage.tsx
│   │   ├── placeholders/
│   │   │   └── FeaturePlaceholderPage.tsx
│   │   └── public/
│   │       ├── LandingPage.tsx
│   │       ├── NotFoundPage.tsx
│   │       └── SecurityArchitecturePage.tsx
│   ├── hooks/
│   │   ├── index.ts
│   │   ├── use-auth.ts
│   │   ├── use-document-title.ts
│   │   └── use-vault-state.ts
│   ├── lib/
│   │   ├── api/
│   │   │   ├── client.ts
│   │   │   ├── config.ts
│   │   │   ├── csrf.ts
│   │   │   ├── errors.ts
│   │   │   ├── index.ts
│   │   │   ├── types.ts
│   │   │   └── modules/
│   │   │       ├── activity.ts
│   │   │       ├── admin.ts
│   │   │       ├── auth.ts
│   │   │       ├── health.ts
│   │   │       └── vault.ts
│   │   ├── crypto/                  # Phase 06 client cryptography engine (unchanged)
│   │   ├── utils.ts
│   │   └── validation/
│   │       ├── common.ts
│   │       └── index.ts
│   ├── styles/
│   │   └── globals.css
│   └── types/
│       └── api.ts
└── tests/
    ├── setup.ts
    ├── crypto/                      # 4 files (16 tests, Node environment)
    └── foundation/                  # 4 files (17 tests, jsdom + axe-core)
```

Note: The legacy Phase 01 placeholder [src/app/AppShell.tsx](file:///d:/Projects/securevault/frontend/src/app/AppShell.tsx) was deleted and replaced by [src/app/layouts/AppShell.tsx](file:///d:/Projects/securevault/frontend/src/app/layouts/AppShell.tsx).

---

## 3. Design System & Tokens

[src/styles/globals.css](file:///d:/Projects/securevault/frontend/src/styles/globals.css) uses `@import 'tailwindcss';`, `@import 'tw-animate-css';`, `@custom-variant dark (&:is(.dark *));`, and `@theme inline` to expose CSS custom properties defined in `:root, .dark` (`index.html` sets `class="dark"` on `<html>`):

| Category | CSS Custom Properties (`:root, .dark`) | Purpose / Values |
|---|---|---|
| **Layout Dimensions** | `--radius`, `--sidebar-width`, `--sidebar-collapsed-width`, `--header-height` | `0.625rem`, `15.5rem`, `4.25rem`, `3.75rem` |
| **Dark Navy Surfaces** | `--background`, `--surface`, `--surface-elevated`, `--card`, `--popover` | `oklch(0.125 0.024 264)` to `oklch(0.185 0.026 264)` |
| **Sidebar Surfaces** | `--sidebar`, `--sidebar-foreground`, `--sidebar-accent`, `--sidebar-accent-foreground`, `--sidebar-border` | Dedicated sidebar surface, active nav pill, and border contrast |
| **Text & Neutral Hierarchy** | `--foreground`, `--secondary`, `--secondary-foreground`, `--muted`, `--muted-foreground` | Primary light slate foreground (`oklch(0.955 0.01 255)`) and secondary/muted slate tones |
| **Violet & Slate Accents** | `--primary`, `--primary-foreground`, `--accent`, `--accent-foreground` | `--primary: oklch(0.62 0.2 285)` and `--accent: oklch(0.55 0.16 252)` |
| **Semantic Status** | `--success`, `--warning`, `--destructive`, `--info` (plus `*-foreground`) | Status indicator tokens mapped in Tailwind `@theme inline` |
| **Borders & Focus Rings** | `--border`, `--border-subtle`, `--input`, `--ring` | Input/card borders and `--ring: oklch(0.65 0.2 285)` keyboard focus outlines |
| **Typography** | `--font-sans`, `--font-mono` | `'Inter'` / system sans-serif stack and `'JetBrains Mono'` / system monospace stack |
| **Radius & Elevation** | `--radius-xs..xl`, `--shadow-card`, `--shadow-popover` | Derived from `--radius` (`0.625rem`) and subtle dark elevation shadows |
| **Reduced Motion** | `@media (prefers-reduced-motion: reduce)` | Collapses animation/transition durations and disables smooth scrolling |

---

## 4. Routing Architecture & Guards

### Route Registry ([route-config.ts](file:///d:/Projects/securevault/frontend/src/app/router/route-config.ts))

All 16 named routes live in `APP_ROUTES` and `ROUTE_REGISTRY`, complemented by the wildcard `*` `NotFoundPage` route in [AppRouter.tsx](file:///d:/Projects/securevault/frontend/src/app/router/AppRouter.tsx):

| Constant / Route Path | Scope | Allowed Roles | Sidebar / Parent | Phase 08 Page Component |
|---|---|---|---|---|
| `APP_ROUTES.home` (`/`) | `public` | — | Top public nav | `LandingPage` |
| `APP_ROUTES.security` (`/security`) | `public` | — | Top public nav | `SecurityArchitecturePage` |
| `APP_ROUTES.login` (`/login`) | `guest-only` | — | `PublicAuthLayout` | `AuthPlaceholderPage` (`mode="login"`) |
| `APP_ROUTES.register` (`/register`) | `guest-only` | — | `PublicAuthLayout` | `AuthPlaceholderPage` (`mode="register"`) |
| `APP_ROUTES.appOverview` (`/app`) | `protected` | `['user']` | Sidebar: Overview | `FeaturePlaceholderPage` |
| `APP_ROUTES.appVault` (`/app/vault`) | `protected` | `['user']` | Sidebar: Vault | `FeaturePlaceholderPage` |
| `APP_ROUTES.appVaultNew` (`/app/vault/new`) | `protected` | `['user']` | Parent: `/app/vault` | `FeaturePlaceholderPage` |
| `APP_ROUTES.appVaultDetail` (`/app/vault/:id`) | `protected` | `['user']` | Parent: `/app/vault` | `FeaturePlaceholderPage` |
| `APP_ROUTES.appGenerator` (`/app/generator`) | `protected` | `['user']` | Sidebar: Password Generator | `FeaturePlaceholderPage` |
| `APP_ROUTES.appSecurity` (`/app/security`) | `protected` | `['user']` | Sidebar: Security | `FeaturePlaceholderPage` |
| `APP_ROUTES.appActivity` (`/app/activity`) | `protected` | `['user']` | Sidebar: Activity History | `FeaturePlaceholderPage` |
| `APP_ROUTES.appSettings` (`/app/settings`) | `protected` | `['user']` | Sidebar: Settings | `FeaturePlaceholderPage` |
| `APP_ROUTES.appProfile` (`/app/profile`) | `protected` | `['user']` | Parent: `/app` | `FeaturePlaceholderPage` |
| `APP_ROUTES.adminOverview` (`/admin`) | `protected` | `['admin']` | Sidebar: Overview | `FeaturePlaceholderPage` |
| `APP_ROUTES.adminUsers` (`/admin/users`) | `protected` | `['admin']` | Sidebar: Users | `FeaturePlaceholderPage` |
| `APP_ROUTES.adminSecurityEvents` (`/admin/security-events`) | `protected` | `['admin']` | Sidebar: Security Events | `FeaturePlaceholderPage` |
| `*` | `public` | — | Catch-all 404 | `NotFoundPage` |

Helper functions in `route-config.ts`:
- `resolveRouteMetadata(pathname)` — exact or `:param` pattern lookup via `matchesRoutePattern()`.
- `getSidebarItemsForRole(role)` — returns role-filtered sidebar entries (`showInSidebar && allowedRoles?.includes(role)`).
- `getDefaultHomeForRole(role)` — returns `/admin` for `'admin'` and `/app` for `'user'`.

All page components are code-split using `React.lazy()` under `<Suspense fallback={<PageLoadingState label="Loading route…" description="" />}>`.

### Route Guards ([guards.tsx](file:///d:/Projects/securevault/frontend/src/app/router/guards.tsx))

- **`ProtectedRoute`**: Renders `<PageLoadingState />` while `status === 'loading'` (never flashing protected chrome before `GET /api/v1/auth/me` settles). Redirects unauthenticated visitors to `APP_ROUTES.login` (`replace`, preserving `state.from`).
- **`RoleRoute`**: Enforces `allowedRoles`. Redirects missing sessions to `APP_ROUTES.login` and cross-role users to `getDefaultHomeForRole(user.role)` (e.g., Admins leaving `/app/*` toward `/admin`; Regular Users leaving `/admin/*` toward `/app`).
- **`GuestOnlyRoute`**: Renders `<PageLoadingState />` while loading and redirects authenticated users on `/login` or `/register` to `getDefaultHomeForRole(user.role)` to avoid redirect loops.

---

## 5. Application Layouts & Navigation

- **[PublicLayout.tsx](file:///d:/Projects/securevault/frontend/src/app/layouts/PublicLayout.tsx)**: Sticky top navigation with `BrandMark`, `Overview` / `Security Architecture` links, skip-to-content link (`#public-main-content`), session-aware action buttons (`Open Workspace` vs `Sign in` / `Create account`), and footer.
- **[PublicAuthLayout.tsx](file:///d:/Projects/securevault/frontend/src/app/layouts/PublicAuthLayout.tsx)**: Minimal centered (`max-w-md`) layout with `BrandMark`, `Back to overview` link, and explicit v1 non-recovery policy footer.
- **[AppShell.tsx](file:///d:/Projects/securevault/frontend/src/app/layouts/AppShell.tsx)**: Responsive authenticated workspace combining:
  - Skip-to-main link (`#main-content`),
  - Collapsible desktop sidebar (`DesktopSidebar` switching between `--sidebar-width` and `--sidebar-collapsed-width` with `<Tooltip>` labels when collapsed),
  - Accessible mobile navigation drawer implemented via `Dialog` (`DialogTitle` + `DialogDescription` for screen readers),
  - Sticky `TopBar` displaying mobile menu trigger, breadcrumb trail from `resolveRouteMetadata()`, role/vault badge (`Vault Unlocked` / `Vault Locked` / `Vault Uninitialized` for Regular Users; `Administrator` for Admins), and an account `DropdownMenu` with role-scoped links and `Sign out`,
  - `<main id="main-content">` page header synchronized via `useDocumentTitle(title)`.

---

## 6. UI Component Inventory

All 21 primitive modules under `frontend/src/components/ui/` are re-exported from [src/components/ui/index.ts](file:///d:/Projects/securevault/frontend/src/components/ui/index.ts):

| Component Module | Underlying Base / Notes |
|---|---|
| `alert-dialog.tsx` | `radix-ui` `AlertDialog` (`Root`, `Trigger`, `Content`, `Header`, `Footer`, `Title`, `Description`, `Action`, `Cancel`) |
| `avatar.tsx` | `radix-ui` `Avatar` (`Avatar`, `AvatarImage`, `AvatarFallback`) |
| `badge.tsx` | `class-variance-authority` (`default`, `secondary`, `neutral`, `info`, `success`, `warning`, `destructive`, `outline`) |
| `button.tsx` + `button-variants.ts` | `radix-ui` `Slot` + CVA (`default`, `secondary`, `outline`, `ghost`, `destructive` × `sm`, `md`, `lg`, `icon`), `loading` prop renders `Spinner` and `aria-busy` |
| `card.tsx` | `Card`, `CardHeader`, `CardTitle`, `CardDescription`, `CardContent`, `CardFooter` |
| `checkbox.tsx` | `radix-ui` `Checkbox` |
| `dialog.tsx` | `radix-ui` `Dialog` (`Dialog`, `DialogTrigger`, `DialogClose`, `DialogOverlay`, `DialogContent`, `DialogHeader`, `DialogFooter`, `DialogTitle`, `DialogDescription`) |
| `dropdown-menu.tsx` | `radix-ui` `DropdownMenu` with `variant="destructive"` item styling |
| `icon-button.tsx` | Accessible `Button size="icon"` wrapper requiring an explicit `label` for `aria-label` |
| `input.tsx` | CVA `default` / `error` variants with `invalid` / `aria-invalid` normalization |
| `label.tsx` | `radix-ui` `Label` with `required` indicator (`*`) |
| `password-input.tsx` | Masked-by-default `Input` with `autoComplete="off"`, `spellCheck={false}`, and `aria-pressed` visibility toggle (`Show password` / `Hide password`) |
| `radio-group.tsx` | `radix-ui` `RadioGroup` + `RadioGroupItem` |
| `select.tsx` | `radix-ui` `Select` (`Select`, `SelectGroup`, `SelectValue`, `SelectTrigger`, `SelectContent`, `SelectLabel`, `SelectItem`, `SelectSeparator`) |
| `separator.tsx` | `radix-ui` `Separator` |
| `skeleton.tsx` | Animated loading skeleton box |
| `spinner.tsx` | Accessible status spinner (`sm`, `md`, `lg`, optional `decorative`) |
| `switch.tsx` | `radix-ui` `Switch` |
| `tabs.tsx` | `radix-ui` `Tabs` (`Tabs`, `TabsList`, `TabsTrigger`, `TabsContent`) |
| `textarea.tsx` | Multi-line form input with `invalid` error state support |
| `tooltip.tsx` | `radix-ui` `Tooltip` (`TooltipProvider`, `Tooltip`, `TooltipTrigger`, `TooltipContent`) |

CVA variant objects used outside component rendering (such as `buttonVariants`) and hooks (`useAuth`, `useVaultState`) reside in separate non-component modules to preserve Vite React Refresh cleanliness under ESLint (`react-refresh/only-export-components`).

---

## 7. Form Infrastructure & Shared Validation

- **[form-field.tsx](file:///d:/Projects/securevault/frontend/src/components/forms/form-field.tsx)**: Render-prop `FormField` generating stable `useId()` bindings (`id`, `descriptionId`, `errorId`, `describedBy`, `invalid`), associating `<Label htmlFor>`, hint paragraphs, and `role="alert"` validation errors.
- **[controlled-fields.tsx](file:///d:/Projects/securevault/frontend/src/components/forms/controlled-fields.tsx)**: `react-hook-form` `Controller` adapters for `FormTextField`, `FormPasswordField`, `FormTextareaField`, `FormSelectField`, `FormCheckboxField`, and `FormSwitchField`.
- **[form-error.tsx](file:///d:/Projects/securevault/frontend/src/components/forms/form-error.tsx)**: `FormErrorBanner` presenting sanitized server/form errors plus optional correlation `requestId`.
- **[common.ts](file:///d:/Projects/securevault/frontend/src/lib/validation/common.ts)**: Shared Zod v4 schemas:
  - `emailSchema` (`trim().toLowerCase().min(3).max(254).email()` matching backend normalization),
  - `accountPasswordSchema` (`12..128` chars + non-whitespace check matching backend policy),
  - `canonicalUuidSchema` (`z.string().uuid()`).

---

## 8. Feedback Components

- **[loading-state.tsx](file:///d:/Projects/securevault/frontend/src/components/feedback/loading-state.tsx)**: `PageLoadingState`, `SectionLoadingState`, and `CardSkeletonGrid`.
- **[empty-state.tsx](file:///d:/Projects/securevault/frontend/src/components/feedback/empty-state.tsx)**: `EmptyState` with icon, title, description, and action slot.
- **[error-state.tsx](file:///d:/Projects/securevault/frontend/src/components/feedback/error-state.tsx)**: `ErrorState` handling `inline`, `form`, `page`, `network`, `unauthorized`, and `generic` presentations with optional retry and correlation `Request ID`.
- **[error-boundary.tsx](file:///d:/Projects/securevault/frontend/src/components/feedback/error-boundary.tsx)**: Root `ErrorBoundary` catching unexpected React tree failures without logging secrets or exposing stack traces.
- **[toast.tsx](file:///d:/Projects/securevault/frontend/src/components/feedback/toast.tsx)** + **[notify.ts](file:///d:/Projects/securevault/frontend/src/components/feedback/notify.ts)**: `AppToaster` (dark-themed Sonner container) and `notify.{success,error,warning,info,dismiss}` facade for non-secret user feedback.

---

## 9. API Client & CSRF Synchronization

All HTTP communication goes through [src/lib/api/](file:///d:/Projects/securevault/frontend/src/lib/api/client.ts) and the Vite same-origin development proxy configured in [vite.config.ts](file:///d:/Projects/securevault/frontend/vite.config.ts) (`/api` and `/health` forwarded to `http://127.0.0.1:3000` with `changeOrigin: false` so `Origin` checks succeed identically in development).

Key security and reliability behaviors:

- **Same-origin enforcement ([config.ts](file:///d:/Projects/securevault/frontend/src/lib/api/config.ts))**: `buildSameOriginApiUrl()` throws a `TypeError` for absolute URLs (`https://...`), protocol-relative URLs (`//...`), or scheme prefixes before issuing `fetch`.
- **HttpOnly session cookies & request tracing ([client.ts](file:///d:/Projects/securevault/frontend/src/lib/api/client.ts))**: Every request sets `credentials: 'include'`, `Accept: 'application/json'`, a canonical lowercase UUIDv4 `X-Request-Id` (`createClientRequestId()`), and a default `15_000 ms` abort timeout (`DEFAULT_REQUEST_TIMEOUT_MS`).
- **CSRF double-submit synchronization ([csrf.ts](file:///d:/Projects/securevault/frontend/src/lib/api/csrf.ts))**:
  - Reads the non-HttpOnly `sv_csrf` cookie via `readCsrfCookie()` or falls back to an in-memory JS cache (`memoryCsrfToken`), coalescing concurrent `GET /api/v1/auth/csrf` handshakes via `inflightCsrfPromise`.
  - Attaches `X-CSRF-Token` on mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
  - Automatically clears the cached CSRF token and retries **once** on `CSRF_INVALID` responses.
  - Never reads from or writes to `localStorage`, `sessionStorage`, or IndexedDB.
- **Typed API Modules & Error Normalization ([errors.ts](file:///d:/Projects/securevault/frontend/src/lib/api/errors.ts), `modules/*`)**:
  - Normalizes backend error envelopes and HTTP/network/timeout/abort/non-JSON failures into `ApiClientError`.
  - Notifies `subscribeUnauthorized()` listeners when authenticated calls receive `401 UNAUTHORIZED`.
  - Provides typed endpoint wrappers: `healthApi`, `authApi`, `vaultApi`, `activityApi`, and `adminApi.updateUserStatus()`.

---

## 10. Authentication & Vault State Providers

- **[AuthProvider.tsx](file:///d:/Projects/securevault/frontend/src/app/providers/AuthProvider.tsx)** (consumed via [use-auth.ts](file:///d:/Projects/securevault/frontend/src/hooks/use-auth.ts)):
  - Maintains `status: 'loading' | 'authenticated' | 'unauthenticated'`, `user: MeResponse | null`, `error`, `isAuthenticated`, `isLoading`, `refreshSession()`, `logout()`, and `clearAuthError()`.
  - Hydrates session state on mount by calling `GET /api/v1/auth/me` (unless `initialUser` is supplied cleanly in tests) and subscribes to global `401` events via `subscribeUnauthorized()`.
  - `logout()` invokes `POST /api/v1/auth/logout`, clears cached CSRF state (`clearCsrfCache()`), and resets `user` and `status` in memory.
- **[VaultStateProvider.tsx](file:///d:/Projects/securevault/frontend/src/app/providers/VaultStateProvider.tsx)** (consumed via [use-vault-state.ts](file:///d:/Projects/securevault/frontend/src/hooks/use-vault-state.ts)):
  - Tracks non-secret operational `VaultState`: `'uninitialized' | 'locked' | 'unlocked'`.
  - Holds the active Phase 06 `VaultKeyHandle` only in memory paired with `user.id` (`HeldKeyEntry`), automatically locking/clearing on `lockVault()`, user change, sign-out (`!isAuthenticated`), role change (`user.role !== 'user'`), or provider unmount.
  - Never accesses browser persistent storage and never derives or unlocks keys automatically at boot.

---

## 11. Accessibility & Automated Testing

- **Accessibility (`tests/foundation/accessibility.test.tsx`)**: Runs `axe-core` (`4.14.1`) against rendered public landing (`/`), auth placeholder (`/login`), authenticated Regular User `AppShell` (`/app`), `FormField` Zod validation alert bindings (`aria-invalid` + `aria-describedby` + `role="alert"`), and open `Dialog` ARIA landmarks (`color-contrast` disabled under jsdom since jsdom lacks a layout CSS color engine).
- **Vitest project split ([vitest.config.ts](file:///d:/Projects/securevault/frontend/vitest.config.ts))**:
  - `crypto` project (`node` environment): 4 files, 16 tests (Phase 06).
  - `foundation` project (`jsdom` environment with [tests/setup.ts](file:///d:/Projects/securevault/frontend/tests/setup.ts) polyfills and `afterEach(cleanup)`):
    - [api-client.test.ts](file:///d:/Projects/securevault/frontend/tests/foundation/api-client.test.ts) (5 tests)
    - [components.test.tsx](file:///d:/Projects/securevault/frontend/tests/foundation/components.test.tsx) (5 tests)
    - [routing.test.tsx](file:///d:/Projects/securevault/frontend/tests/foundation/routing.test.tsx) (5 tests)
    - [accessibility.test.tsx](file:///d:/Projects/securevault/frontend/tests/foundation/accessibility.test.tsx) (2 tests)
  - Total: **8 test files, 33 tests passing** with V8 coverage reporting enabled (`pnpm test:coverage`).

---

## 12. Known Limitations & Deferred Scope

1. **Visual Verification — Limited**: Automated browser UI inspection via Chrome DevTools MCP was unavailable during Phase 08 because Chrome was not running with remote debugging enabled (`DevToolsActivePort` absent). Live HTTP verification confirmed `GET http://localhost:5173/` (`200 OK`), Vite proxy `GET http://localhost:5173/api/v1/health` (`200 OK`), and `GET http://localhost:5173/api/v1/auth/me` (`401 UNAUTHORIZED`). Visual screenshot capture belongs to Phase 10 / Phase 13 (`docs/screenshots/`).
2. **Pre-existing Repo-Wide Prettier Baseline (`pnpm format:check`)**: Repo-wide `pnpm format:check` exits `1` strictly due to 13 pre-existing Phase 01/06 files (`components.json`, `eslint.config.js`, `index.html`, `prettier.config.mjs`, `src/lib/crypto/{aad,errors,index,key-management,types}.ts`, `src/lib/utils.ts`, `src/main.tsx`, `src/types/api.ts`, `src/vite-env.d.ts`), which were left untouched to keep Phase 08 diffs isolated. All Phase 08 files pass Prettier cleanly.
3. **Admin Read Endpoints Pending Backend Support**: `/admin`, `/admin/users`, and `/admin/security-events` are routed with `RoleRoute` and structural `FeaturePlaceholderPage` notices, and `adminApi.updateUserStatus` (`PATCH /api/v1/admin/users/:id/status`) is typed and tested. Backend handlers for `GET /api/v1/admin/dashboard`, `GET /api/v1/admin/users`, and `GET /api/v1/admin/security-events` remain outside Phase 08 scope and must be added before Phase 09 Admin Console data binding.
4. **jsdom Canvas Warning on Sonner Toast Tests**: Running `tests/foundation/components.test.tsx` in jsdom emits a non-fatal `Not implemented: HTMLCanvasElement's getContext() method` warning when Sonner renders toast feedback; all assertions pass.
