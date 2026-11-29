---
status: accepted
---

# Strict Separation Between Administrators and Personal Vault Ownership

Accounts with the `admin` role are prohibited from initializing or owning a personal vault (`403 Forbidden` on `/api/v1/vault*`, and UI routing directs admins strictly to `/admin/*`). Administrative duties remain isolated to user status management, aggregate non-sensitive telemetry, and server-verified security events.

## Considered Options

- **Dual-role admins able to own personal vaults**: Blurs privilege boundaries in authorization middleware and UI navigation, increasing threat-model complexity.
- **Strict role isolation (chosen)**: Aligns directly with least privilege and prevents any admin workflow from touching vault item routes or client key material.

## Consequences

- An individual who wants both a personal vault and administrative access must maintain separate `user` and `admin` accounts.
- Vault authorization middleware can assert `role == RegularUser` uniformly across all `/vault*` handlers.

