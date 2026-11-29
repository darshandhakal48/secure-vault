---
status: accepted
---

# Allowlisted Endpoint for Client-Reported Vault Lock and Unlock Activity

Because vault locking and unlocking occur purely inside browser memory without touching `/vault*` persistence endpoints, the backend exposes a rate-limited `POST /api/v1/activity/events` endpoint restricted to an explicit allowlist (`vault_unlocked`, `vault_locked_manual`, `vault_locked_auto`). Events recorded through this endpoint are tagged `event_source = 'client_reported'` in `audit_logs` and rendered with a distinct unverified badge in Activity History.

## Considered Options

- **Store lock/unlock history only in browser storage**: Lost when clearing browser state or switching browsers, and absent from `GET /api/v1/activity`.
- **Infer unlock from `GET /api/v1/vault/items`**: Inaccurate because items can be fetched once and unlocked/locked locally multiple times, and auto-lock makes no vault API call.
- **Allowlisted `POST /api/v1/activity/events` tagged `client_reported` (chosen)**: Preserves unified personal activity history while explicitly separating unverified client telemetry from server-verified security evidence.

## Consequences

- Backend code and documentation must never treat `client_reported` rows as authoritative security evidence or expose them as server-verified admin security alerts.
- Requests outside the small allowlist are rejected with `400 Bad Request` / `422 Unprocessable Entity` and cannot inject arbitrary `event_type` strings.

