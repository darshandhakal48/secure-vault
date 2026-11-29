# Infrastructure Troubleshooting Guide

Quick diagnostic commands and fixes for local Windows + Docker Desktop infrastructure issues.

---

## 1. Docker Daemon Not Running
- **Symptom**: `open //./pipe/docker_engine: The system cannot find the file specified.`
- **Check**: `docker info`
- **Fix**: Launch **Docker Desktop**, wait for the whale icon to report running, and re-run `.\infrastructure\scripts\infra-check.ps1`.

## 2. WSL2 Unavailable or Low Disk Space on `C:`
- **Symptom**: Image pull fails with `no space left on device` or `C:` drops near `0 GB`.
- **Check**: `Get-PSDrive C,D` and `wsl -l -v`
- **Fix**: In **Docker Desktop → Settings → Resources → Advanced**, relocate **Disk image location** to a drive with ample free space (e.g., `D:\Softwares\DockerDesktopWSL`) and click **Apply & restart**.

## 3. Port Conflicts (`5432` or `9000`)
- **Symptom**: `Bind for 127.0.0.1:5432 failed: port is already allocated`.
- **Check**: `Get-NetTCPConnection -LocalPort 5432,9000 -State Listen | Format-Table LocalPort, OwningProcess`
- **Fix**: Stop conflicting local PostgreSQL/service processes (e.g., host Windows PostgreSQL service) or adjust `POSTGRES_PORT` / `SONARQUBE_PORT` in `.env` intentionally.

## 4. `vm.max_map_count` Too Low / SonarQube Exits Immediately
- **Symptom**: `max virtual memory areas vm.max_map_count [65530] is too low, increase to at least [262144]`.
- **Check**: `wsl -d docker-desktop -- cat /proc/sys/vm/max_map_count` and `.\infrastructure\scripts\infra-logs.ps1 -Service sonarqube`
- **Fix**: Apply temporarily with `wsl -d docker-desktop -- sysctl -w vm.max_map_count=524288` (resets when Docker Desktop restarts) and restart `sonarqube`.

## 5. Insufficient Docker Memory
- **Symptom**: SonarQube (`es` / `ce` / `web`) killed with exit code `137` (OOM).
- **Check**: `docker inspect securevault_sonarqube --format '{{.State.OOMKilled}} {{.State.ExitCode}}'`
- **Fix**: Ensure Docker Desktop/WSL2 has at least `4–6 GB` RAM available and close heavy background apps.

## 6. PostgreSQL Unhealthy or Authentication Failure
- **Symptom**: `app_db` or `sonarqube_db` shows `unhealthy` or `password authentication failed`.
- **Check**: `.\infrastructure\scripts\infra-logs.ps1 -Service app_db`
- **Cause**: Changing `POSTGRES_USER`, `POSTGRES_PASSWORD`, or `SONARQUBE_DB_PASSWORD` in `.env` *after* the persistent volume was already initialized does not retroactively change passwords inside the existing data volume.
- **Fix**: Either restore the matching credentials in `.env`, alter the role password inside PostgreSQL via `docker exec`, or run `.\infrastructure\scripts\infra-reset.ps1` if resetting local dev volumes is acceptable.

## 7. SonarQube Cannot Connect to `sonarqube_db` or Takes Long to Start
- **Symptom**: `Connection refused` or `/api/system/status` fails on first boot.
- **Check**: `docker compose ps` and `.\infrastructure\scripts\infra-logs.ps1 -Service sonarqube -Tail 120`
- **Fix**: Verify `securevault_sonarqube_db` is `healthy`, wait 60–120 seconds on initial schema bootstrap, then re-check `Invoke-RestMethod http://localhost:9000/api/system/status`.

## 8. Volume Permission Errors (SonarQube)
- **Symptom**: `AccessDeniedException` on `/opt/sonarqube/data` or `/opt/sonarqube/extensions`.
- **Fix**: Always use named Docker volumes (`securevault_sonarqube_*`), not Windows NTFS bind mounts, for SonarQube runtime directories.

