-- SecureVault Initial Schema (Phase 04)
-- Authoritative reference: docs/DATABASE_SCHEMA.md
-- Zero-plaintext invariant: vault_items stores encrypted payloads only.

CREATE TABLE users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_users_email_normalized CHECK (
        email = lower(btrim(email))
        AND length(email) BETWEEN 3 AND 254
    ),
    CONSTRAINT chk_users_role CHECK (role IN ('user', 'admin')),
    CONSTRAINT chk_users_status CHECK (status IN ('active', 'inactive'))
);

CREATE TABLE vaults (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    kdf_algorithm TEXT NOT NULL,
    kdf_params JSONB NOT NULL,
    kdf_salt BYTEA NOT NULL,
    encryption_algorithm TEXT NOT NULL,
    encrypted_sentinel BYTEA NOT NULL,
    verification_nonce BYTEA NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_vaults_id_user_id UNIQUE (id, user_id),
    CONSTRAINT chk_vaults_kdf_algorithm CHECK (kdf_algorithm = 'argon2id'),
    CONSTRAINT chk_vaults_kdf_salt_len CHECK (octet_length(kdf_salt) = 16),
    CONSTRAINT chk_vaults_encryption_algorithm CHECK (encryption_algorithm = 'AES-256-GCM'),
    CONSTRAINT chk_vaults_sentinel_len CHECK (octet_length(encrypted_sentinel) BETWEEN 16 AND 256),
    CONSTRAINT chk_vaults_nonce_len CHECK (octet_length(verification_nonce) = 12),
    CONSTRAINT chk_vaults_key_version CHECK (key_version >= 1)
);

CREATE TABLE vault_items (
    id UUID PRIMARY KEY,
    vault_id UUID NOT NULL,
    user_id UUID NOT NULL,
    ciphertext BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_vault_items_vault_owner
        FOREIGN KEY (vault_id, user_id)
        REFERENCES vaults(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT chk_vault_items_ciphertext_len CHECK (octet_length(ciphertext) BETWEEN 16 AND 16384),
    CONSTRAINT chk_vault_items_nonce_len CHECK (octet_length(nonce) = 12),
    CONSTRAINT chk_vault_items_schema_version CHECK (schema_version >= 1)
);

CREATE INDEX idx_vault_items_user_vault
    ON vault_items (user_id, vault_id, updated_at DESC);

CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_id UUID NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sessions_user_active
    ON sessions (user_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY,
    user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    event_source TEXT NOT NULL,
    ip_address INET NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_audit_logs_event_source CHECK (
        event_source IN ('server_verified', 'client_reported')
    )
);

CREATE INDEX idx_audit_logs_user_created
    ON audit_logs (user_id, created_at DESC);

CREATE INDEX idx_audit_logs_source_type_created
    ON audit_logs (event_source, event_type, created_at DESC);

