# Database Infrastructure Setup

SecureVault provisions **two completely separate PostgreSQL 16 (`postgres:16-alpine`) instances** inside Docker Compose (`docker-compose.yml`).

---

## 1. Why Two Separate PostgreSQL Instances

1. **Blast-radius & privilege isolation**: Application authentication, encrypted vault blobs, sessions, and security audit logs (`app_db`) never coexist with SonarQube internal scan metadata (`sonarqube_db`).
2. **Lifecycle & schema independence**: SonarQube manages its own schema upgrades automatically during container startup, whereas `securevault_db` will be controlled strictly by SQLx migrations starting in Phase 04.
3. **Network isolation**: `sonarqube_db` is reachable **only** inside the `securevault_net` Docker bridge network and publishes zero ports to the Windows host.

---

## 2. Database Accounts & Least Privilege

| Service | Host Port | DB Name | Runtime Role | Privilege Level |
|---|---|---|---|---|
| `app_db` (`securevault_app_db`) | `127.0.0.1:5432` | `securevault_db` | `securevault_app` (`POSTGRES_USER`) | **Non-superuser** (`NOSUPERUSER NOCREATEDB NOCREATEROLE`), owns `securevault_db` via [ADR-0006](file:///d:/Projects/securevault/docs/decisions/0006-non-superuser-app-db-role.md) |
| `sonarqube_db` (`securevault_sonarqube_db`) | *Internal only* | `sonarqube_db` | `sonar` (`SONARQUBE_DB_USER`) | Dedicated SonarQube DB owner |

- On first boot of `app_db`, `/docker-entrypoint-initdb.d/01-init-app-role.sh` creates `securevault_app` and `securevault_db` using `POSTGRES_SUPERUSER` (`postgres`), then revokes `PUBLIC` creation rights on schema `public` and grants ownership to `securevault_app`.
- **No application tables or migrations exist in Phase 02** (implemented in Phase 04).

---

## 3. Host vs. Container Networking

- **Axum backend (runs directly on Windows)**: Connect using **`localhost:5432`** (`DATABASE_URL=postgres://securevault_app:<password>@localhost:5432/securevault_db`).
- **SonarQube container (runs inside Docker)**: Connects to its database using the Compose service name **`sonarqube_db:5432`** (`SONAR_JDBC_URL=jdbc:postgresql://sonarqube_db:5432/sonarqube_db`).

---

## 4. Verifying Connectivity

Verify PostgreSQL readiness and role privileges from PowerShell without printing `.env` passwords:

```powershell
docker exec securevault_app_db pg_isready -U securevault_app -d securevault_db
docker exec securevault_app_db psql -U securevault_app -d securevault_db -c "SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user;"
```

Expected: `rolsuper` is `f` (false).

