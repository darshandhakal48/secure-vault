# SecureVault — Database Schema

**Engine:** PostgreSQL 16 (`securevault_db`)  
**Migration Tool:** SQLx (`backend/migrations/`)

---

## 1. Entity-Relationship Model

```mermaid
erDiagram
    USERS ||--o| VAULTS : "owns (user role only)"
    VAULTS ||--o{ VAULT_ITEMS : "contains (composite vault_id, user_id)"
    USERS ||--o{ SESSIONS : "holds"
    USERS ||--o{ AUDIT_LOGS : "triggers (nullable)"

    USERS {
        uuid id PK
        text email UK
        text password_hash
        text role
        text status
        timestamptz created_at
        timestamptz updated_at
    }

    VAULTS {
        uuid id PK
        uuid user_id UK
        text kdf_algorithm
        jsonb kdf_params
        bytea kdf_salt
        text encryption_algorithm
        bytea encrypted_sentinel
        bytea verification_nonce
        int key_version
        timestamptz created_at
        timestamptz updated_at
    }

    VAULT_ITEMS {
        uuid id PK
        uuid vault_id FK
        uuid user_id FK
        bytea ciphertext
        bytea nonce
        int schema_version
        timestamptz created_at
        timestamptz updated_at
    }

    SESSIONS {
        uuid id PK
        uuid user_id FK
        uuid token_id UK
        timestamptz expires_at
        timestamptz revoked_at
        timestamptz created_at
    }

    AUDIT_LOGS {
        uuid id PK
        uuid user_id FK
        text event_type
        text event_source
        inet ip_address
        jsonb metadata
        timestamptz created_at
    }
```

---

## 2. Table Definitions & Integrity Constraints

### 2.1 `users`
- `id UUID PRIMARY KEY`
- `email TEXT NOT NULL UNIQUE` — stored trimmed and lowercased; `CHECK (email = lower(btrim(email)) AND length(email) BETWEEN 3 AND 254)`
- `password_hash TEXT NOT NULL` — Argon2id PHC string (`$argon2id$...`)
- `role TEXT NOT NULL CHECK (role IN ('user', 'admin'))`
- `status TEXT NOT NULL CHECK (status IN ('active', 'inactive')) DEFAULT 'active'`
- `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`

### 2.2 `vaults`
- `id UUID PRIMARY KEY`
- `user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE`
- `kdf_algorithm TEXT NOT NULL CHECK (kdf_algorithm = 'argon2id')`
- `kdf_params JSONB NOT NULL` — validated shape `{ memory_kib, iterations, parallelism }`
- `kdf_salt BYTEA NOT NULL CHECK (octet_length(kdf_salt) = 16)`
- `encryption_algorithm TEXT NOT NULL CHECK (encryption_algorithm = 'AES-256-GCM')`
- `encrypted_sentinel BYTEA NOT NULL CHECK (octet_length(encrypted_sentinel) BETWEEN 16 AND 256)`
- `verification_nonce BYTEA NOT NULL CHECK (octet_length(verification_nonce) = 12)`
- `key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version >= 1)`
- `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Composite uniqueness**: `CONSTRAINT uq_vaults_id_user_id UNIQUE (id, user_id)`

### 2.3 `vault_items`
- `id UUID PRIMARY KEY` (client-generated UUIDv4 per [ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md))
- `vault_id UUID NOT NULL`
- `user_id UUID NOT NULL`
- `ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 16384)`
- `nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12)`
- `schema_version INTEGER NOT NULL DEFAULT 1 CHECK (schema_version >= 1)`
- `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Composite ownership FK**: `CONSTRAINT fk_vault_items_vault_owner FOREIGN KEY (vault_id, user_id) REFERENCES vaults(id, user_id) ON DELETE CASCADE`
- **Indexes**: `idx_vault_items_user_vault (user_id, vault_id, updated_at DESC)`
- **Zero-plaintext invariant**: No columns may ever be added for website, username, password, notes, category, or tags.

### 2.4 `sessions`
- `id UUID PRIMARY KEY`
- `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
- `token_id UUID NOT NULL UNIQUE` — maps to JWT `jti` claim; raw JWTs are never stored
- `expires_at TIMESTAMPTZ NOT NULL`
- `revoked_at TIMESTAMPTZ NULL`
- `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Indexes**: `idx_sessions_user_active (user_id, expires_at) WHERE revoked_at IS NULL`

### 2.5 `audit_logs`
- `id UUID PRIMARY KEY`
- `user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL`
- `event_type TEXT NOT NULL`
- `event_source TEXT NOT NULL CHECK (event_source IN ('server_verified', 'client_reported'))`
- `ip_address INET NULL`
- `metadata JSONB NOT NULL DEFAULT '{}'::jsonb`
- `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Indexes**:
  - `idx_audit_logs_user_created (user_id, created_at DESC)`
  - `idx_audit_logs_source_type_created (event_source, event_type, created_at DESC)`

---

## 3. Operational Isolation, Retention & Admin Seed

- **Database isolation**: SonarQube runs against its own dedicated `sonarqube_db` PostgreSQL container and credentials, completely separate from `securevault_db`.
- **Retention & Hygiene**: Expired and revoked `sessions` older than 30 days are eligible for cleanup; `audit_logs` never store passwords, raw unknown login emails, JWTs, CSRF tokens, Master Passwords, or credential fields.
- **Administrator Initialization**: Executed exclusively via `cargo run --bin seed_admin` reading `ADMIN_SEED_EMAIL` and `ADMIN_SEED_PASSWORD` from the environment (idempotent upsert by email, validates password strength, hashes with Argon2id, assigns `role = 'admin'`, never runs automatically inside `main.rs`).

