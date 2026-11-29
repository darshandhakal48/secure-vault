# SonarQube Community Build Setup

SecureVault pins **`sonarqube:26.10.0.133078-community`** per [ADR-0005](file:///d:/Projects/securevault/docs/decisions/0005-sonarqube-26-10-rust-pinning.md) so the official `sonar-rust` analyzer is bundled alongside JavaScript/TypeScript support.

> [!NOTE]
> **Phase Scope**: Phase 02 deploys and verifies the SonarQube server only. Project creation, quality gates, and source scanning (`clippy-report.json` + Vitest `lcov.info`) belong to **Phase 12**.

---

## 1. Configuration Summary

- **Image**: `sonarqube:26.10.0.133078-community` (`SONARQUBE_IMAGE`)
- **Web Address**: `http://localhost:9000` (bound strictly to `127.0.0.1:9000`)
- **Database**: Dedicated `sonarqube_db` (`postgres:16-alpine`) via `jdbc:postgresql://sonarqube_db:5432/sonarqube_db`
- **Bounded JVM Heaps** (tuned for 16 GB Windows hosts):
  - `SONAR_WEB_JAVAOPTS=-Xmx512m -Xms256m`
  - `SONAR_CE_JAVAOPTS=-Xmx512m -Xms256m`
  - `SONAR_SEARCH_JAVAOPTS=-Xmx768m -Xms768m` (`-Xms` must equal `-Xmx` for Elasticsearch bootstrap checks)
- **File Descriptors**: `ulimits.nofile = 65536`
- **Persistent Volumes**: `securevault_sonarqube_data`, `securevault_sonarqube_extensions`, `securevault_sonarqube_logs`

---

## 2. Windows / WSL2 Kernel Requirements

SonarQube's embedded Elasticsearch requires Linux kernel `vm.max_map_count >= 262144` (with `524288` recommended on general Linux hosts).

Check the live value inside Docker Desktop's WSL2 VM from PowerShell (read-only):

```powershell
wsl -d docker-desktop -- cat /proc/sys/vm/max_map_count
```

- If Docker Desktop's VM reports `< 262144`:
  - **Temporary (until Docker Desktop restarts)**: `wsl -d docker-desktop -- sysctl -w vm.max_map_count=524288`
  - **Persistent**: Configure `%USERPROFILE%\.wslconfig` with `[wsl2]` kernel command line or Docker Desktop settings, then run `wsl --shutdown` and restart Docker Desktop (only modify `.wslconfig` intentionally with user awareness).

---

## 3. Verifying Readiness & First-Time Login

1. **Do not assume container `Up` means ready.** Wait for the official public status endpoint:
   ```powershell
   Invoke-RestMethod -Uri http://localhost:9000/api/system/status
   ```
   Startup succeeds once `"status": "UP"` is returned (first boot initializes SonarQube's database schema and typically takes 60–120 seconds).
2. Open `http://localhost:9000` in your browser.
3. Initial bootstrap login:
   - Username: `admin`
   - Default initial password: `admin`
4. **Mandatory immediately on first login**: SonarQube forces changing the `admin` password to a strong unique credential. Store it securely locally; never commit it to Git.
5. **Advisory note**: `26.10.0.133078-community` carries a published advisory concerning compromised eMudhra CA certificates in its truststore; risk is minimal for offline/localhost-only HTTP scanning (`http://localhost:9000`) and will remain documented in Phase 12/13.

---

## 4. Stopping & Restarting

- Stop cleanly (preserves database and changed admin password): `.\infrastructure\scripts\infra-down.ps1`
- Restart: `.\infrastructure\scripts\infra-up.ps1`

