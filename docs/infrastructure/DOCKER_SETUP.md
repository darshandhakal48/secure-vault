# Docker & Local Infrastructure Setup

This guide covers starting, inspecting, and stopping SecureVault's local Docker Compose infrastructure on Windows 10/11 with PowerShell and Docker Desktop (WSL2 backend).

---

## 1. Prerequisites

- **Windows 10/11** with WSL2 enabled.
- **Docker Desktop** installed and running with the Linux/WSL2 container engine (`Docker 29.9.3`, `Docker Compose v5.7.1` verified).
- **Disk & Memory**: Reserve at least **6–8 GB** of free disk space on the drive hosting Docker Desktop's WSL2 virtual disk (`CustomWslDistroDir`, e.g., `D:\Softwares\DockerDesktopWSL`) and **4–6 GB** of available memory for PostgreSQL + SonarQube.

---

## 2. Environment Setup

Create an untracked `.env` from `.env.example` at the repository root and replace every `REPLACE_WITH_*` placeholder with unique local passwords:

```powershell
Copy-Item .env.example .env
```

`docker-compose.yml` uses required-variable interpolation (`${VAR:?...}`) so missing secrets fail immediately rather than falling back to weak defaults. Never commit `.env`.

---

## 3. Infrastructure Lifecycle Commands (PowerShell)

| Action | Command | Effect |
|---|---|---|
| Preflight & health check | `.\infrastructure\scripts\infra-check.ps1` | Validates Docker, `.env`, Compose syntax, `vm.max_map_count`, ports, and service status |
| Start all services | `.\infrastructure\scripts\infra-up.ps1` | Runs `docker compose up -d`, waits for DB healthchecks, and polls SonarQube readiness |
| Inspect status & volumes | `.\infrastructure\scripts\infra-status.ps1` | Displays container status, ports, persistent volumes, and `/api/system/status` |
| View service logs | `.\infrastructure\scripts\infra-logs.ps1 -Service sonarqube -Tail 100` | Streams/tails container logs safely without printing secrets |
| Stop cleanly | `.\infrastructure\scripts\infra-down.ps1` | Stops containers while **preserving** all persistent named volumes |
| Destructive reset | `.\infrastructure\scripts\infra-reset.ps1` | Requires typing `RESET SECUREVAULT VOLUMES`; deletes containers **and** volumes |

---

## 4. Persistent Volumes & Restart Behavior

All three services (`app_db`, `sonarqube_db`, `sonarqube`) use `restart: unless-stopped` and store data in Docker named volumes:

- `securevault_app_db_data`
- `securevault_sonarqube_db_data`
- `securevault_sonarqube_data`
- `securevault_sonarqube_extensions`
- `securevault_sonarqube_logs`

Stopping Docker Desktop or running `infra-down.ps1` preserves all database and SonarQube state across restarts.

