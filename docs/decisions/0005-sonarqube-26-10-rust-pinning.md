---
status: accepted
---

# Pin SonarQube Community Build 26.10 for Bundled Rust Support

Docker Compose pins `sonarqube:26.10.0.133078-community` paired with a dedicated PostgreSQL container (`sonarqube_db`) rather than `latest` (`26.11+`) or sharing SecureVault's application database. Starting with `26.11`, SonarSource unbundled `sonar-rust` from Community Build distributions, requiring manual plugin JAR management.

## Considered Options

- **Use `sonarqube:community` (`26.11+`) and sideload `sonar-rust` JAR**: Introduces manual JAR version compatibility maintenance outside Docker image pinning.
- **Run TypeScript-only SonarQube and Clippy separately**: Works, but loses unified Rust + TypeScript reporting inside SonarQube when `26.10` already supports bundled Rust + Clippy JSON import.
- **Pin `sonarqube:26.10.0.133078-community` with separate `sonarqube_db` (chosen)**: Keeps local DevSecOps reproducible via Docker Compose while still running `cargo clippy` and `cargo audit` independently.

## Consequences

- Phase 02 Docker verification must confirm `sonarqube:26.10.0.133078-community` pulls cleanly and ingests both Rust (`clippy-report.json`) and TypeScript (`lcov.info`) metrics.
- Sharing the application PostgreSQL instance with SonarQube remains strictly prohibited.

