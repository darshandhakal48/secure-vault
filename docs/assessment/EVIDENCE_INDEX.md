# SecureVault — Assessment Evidence Index

All evidence files below were captured from genuine executions against live SecureVault services (`postgres:16-alpine`, Rust/Axum `127.0.0.1:3000`, React/Vite `localhost:5173`, and `sonarqube:26.10.0.133078-community` `localhost:9000`) using synthetic test accounts only.

## 1. Screenshots (`docs/assessment/evidence/`)

| Figure / File | Category | Description |
|---|---|---|
| [01-landing-page.png](file:///d:/Projects/securevault/docs/assessment/evidence/application/01-landing-page.png) | Application | Public landing view |
| [02-login-page.png](file:///d:/Projects/securevault/docs/assessment/evidence/authentication/02-login-page.png) | Authentication | Account sign-in interface (`HttpOnly` cookie session + CSRF) |
| [03-vault-dashboard.png](file:///d:/Projects/securevault/docs/assessment/evidence/application/03-vault-dashboard.png) | Application | Authenticated Regular User dashboard after Vault initialization |
| [04-vault-items-unlocked.png](file:///d:/Projects/securevault/docs/assessment/evidence/cryptography/04-vault-items-unlocked.png) | Cryptography | **Figure 4:** Unlocked Credential list decrypted client-side (`Argon2id` + `AES-256-GCM`) |
| [05-password-generator.png](file:///d:/Projects/securevault/docs/assessment/evidence/application/05-password-generator.png) | Application | Zero-modulo-bias CSPRNG Password Generator |
| [06-security-health.png](file:///d:/Projects/securevault/docs/assessment/evidence/cryptography/06-security-health.png) | Cryptography | Offline `@zxcvbn-ts` Security Health analyzer |
| [07-admin-dashboard.png](file:///d:/Projects/securevault/docs/assessment/evidence/authorization/07-admin-dashboard.png) | Authorization | **Figure 5:** Administrator Console dashboard (`rate_limit_events_24h` & non-sensitive counts) |
| [08-admin-security-events.png](file:///d:/Projects/securevault/docs/assessment/evidence/authorization/08-admin-security-events.png) | Authorization | Server-verified Security Events feed (`client_reported` events excluded per ADR-0003) |
| [09-sonarqube-dashboard.png](file:///d:/Projects/securevault/docs/assessment/evidence/sonarqube/09-sonarqube-dashboard.png) | SonarQube | **Figure 1:** SonarQube 26.10.0.133078 dashboard post-remediation (`OK`, `0` bugs/vulnerabilities/smells) |
| [10-sonarqube-issues-zero.png](file:///d:/Projects/securevault/docs/assessment/evidence/sonarqube/10-sonarqube-issues-zero.png) | SonarQube | **Figure 2:** SonarQube Issues view confirming `0` open issues |
| [11-sonarqube-measures.png](file:///d:/Projects/securevault/docs/assessment/evidence/sonarqube/11-sonarqube-measures.png) | SonarQube | **Figure 3:** SonarQube Measures view (`17,362` NCLOC, `79.6%` coverage, `0.3%` duplication) |

## 2. Sanitized Log & Verification Snapshots

- [sec14-postgres-inspection.txt](file:///d:/Projects/securevault/docs/assessment/evidence/database/sec14-postgres-inspection.txt) — Verbatim `SEC-14` PostgreSQL 16 role, schema, Argon2id PHC, and opaque `BYTEA` verification
- [sonarqube-26.10-scan-summary.txt](file:///d:/Projects/securevault/docs/assessment/evidence/sonarqube/sonarqube-26.10-scan-summary.txt) — Initial (`1460b596`) vs. remediated (`6baece16`) SonarQube API results
- [SECURITY_VERIFICATION.md](file:///d:/Projects/securevault/docs/testing/SECURITY_VERIFICATION.md) — Consolidated `SEC-01`–`SEC-15` matrix
- [STATIC_ANALYSIS.md](file:///d:/Projects/securevault/docs/testing/STATIC_ANALYSIS.md) — Phase 12 static analysis, triage, and remediation record
