---
status: accepted
---

# Client-Generated UUIDv4 Item IDs for AAD Binding

Vault items must bind their AES-256-GCM Additional Authenticated Data (AAD) to `vault_id`, `item_id`, and `schema_version` during client-side encryption prior to calling `POST /api/v1/vault/items`. The browser therefore generates a UUIDv4 `id` via `crypto.randomUUID()` before encryption, and the backend validates UUIDv4 syntax, rejects ID collisions with `409 Conflict`, and derives `vault_id` and `user_id` exclusively from the authenticated session.

## Considered Options

- **Pre-allocate item IDs via a separate API round-trip**: Doubles creation latency and introduces orphaned reservations if creation fails.
- **Omit `item_id` from AAD on creation**: Weakens cryptographic binding against ciphertext transplantation within the same vault.
- **Client-generated UUIDv4 validated server-side (chosen)**: Preserves single-request creation and full AAD binding without trusting client ownership claims.

## Consequences

- `POST /api/v1/vault/items` accepts an explicit `id` UUID field, while `vault_id` and `user_id` remain strictly server-derived.
- Client code must never trust server-assigned item IDs to retroactively rewrite AAD without re-encryption.

