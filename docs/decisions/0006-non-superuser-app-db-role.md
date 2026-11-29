---
status: accepted
---

# Dedicated Non-Superuser Role for Application PostgreSQL

The official `postgres` container image creates the user named in `POSTGRES_USER` as a cluster `SUPERUSER`. To enforce least privilege so the SecureVault backend never connects as a database superuser, `app_db` initializes with `POSTGRES_SUPERUSER` (`postgres`) strictly for cluster bootstrap and runs `/docker-entrypoint-initdb.d/01-init-app-role.sh` on initial volume creation to provision the non-superuser role (`POSTGRES_USER` = `securevault_app`, `NOSUPERUSER NOCREATEDB NOCREATEROLE`) as owner of `POSTGRES_DB` (`securevault_db`).

## Considered Options

- **Connect Axum directly as the default `postgres` image user**: Grants unnecessary `SUPERUSER` privileges to the application runtime connection pool.
- **Bootstrap separate `POSTGRES_SUPERUSER` + non-superuser `POSTGRES_USER` via entrypoint script (chosen)**: Keeps `app_db` minimal and official while guaranteeing least privilege without adding application tables prematurely in Phase 02.

## Consequences

- `.env` and `.env.example` define both `POSTGRES_SUPERUSER` / `POSTGRES_SUPERUSER_PASSWORD` (for Docker Postgres initialization only) and `POSTGRES_USER` / `POSTGRES_PASSWORD` (used by `DATABASE_URL`).
- Changing `POSTGRES_USER` or `POSTGRES_DB` after the `securevault_app_db_data` volume is initialized requires manual SQL role updates or an explicit volume reset (`infra-reset.ps1`).

