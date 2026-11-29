//! Vault initialization, encrypted item CRUD, and atomic re-encryption DTOs.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Approved Argon2id KDF parameters stored per vault in `vaults.kdf_params`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParamsDto {
    pub memory_kib: i32,
    pub iterations: i32,
    pub parallelism: i32,
}

/// Request body for `POST /api/v1/vault` (`API_CONTRACT.md` §3.3).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeVaultRequest {
    pub kdf_algorithm: String,
    pub kdf_params: KdfParamsDto,
    pub kdf_salt: String,
    pub encryption_algorithm: String,
    pub encrypted_sentinel: String,
    pub verification_nonce: String,
}

impl fmt::Debug for InitializeVaultRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitializeVaultRequest")
            .field("kdf_algorithm", &self.kdf_algorithm)
            .field("kdf_params", &self.kdf_params)
            .field("encryption_algorithm", &self.encryption_algorithm)
            .field("kdf_salt_b64_len", &self.kdf_salt.len())
            .field("encrypted_sentinel_b64_len", &self.encrypted_sentinel.len())
            .field("verification_nonce_b64_len", &self.verification_nonce.len())
            .finish()
    }
}

/// Serialized vault metadata returned by `POST /api/v1/vault`, `GET /api/v1/vault`,
/// and `PUT /api/v1/vault/re-encrypt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub kdf_algorithm: String,
    pub kdf_params: KdfParamsDto,
    pub kdf_salt: String,
    pub encryption_algorithm: String,
    pub encrypted_sentinel: String,
    pub verification_nonce: String,
    pub key_version: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Query parameters for bounded `GET /api/v1/vault/items` listing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultItemsQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Request body for `POST /api/v1/vault/items` (client UUIDv4 ID per ADR-0001).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVaultItemRequest {
    pub id: Uuid,
    pub ciphertext: String,
    pub nonce: String,
    pub schema_version: i32,
}

impl fmt::Debug for CreateVaultItemRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateVaultItemRequest")
            .field("id", &self.id)
            .field("schema_version", &self.schema_version)
            .field("ciphertext_b64_len", &self.ciphertext.len())
            .field("nonce_b64_len", &self.nonce.len())
            .finish()
    }
}

/// Request body for `PUT /api/v1/vault/items/{id}`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateVaultItemRequest {
    pub ciphertext: String,
    pub nonce: String,
    pub schema_version: i32,
}

impl fmt::Debug for UpdateVaultItemRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateVaultItemRequest")
            .field("schema_version", &self.schema_version)
            .field("ciphertext_b64_len", &self.ciphertext.len())
            .field("nonce_b64_len", &self.nonce.len())
            .finish()
    }
}

/// Encrypted item representation returned by all `/api/v1/vault/items*` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultItemDto {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub user_id: Uuid,
    pub ciphertext: String,
    pub nonce: String,
    pub schema_version: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Collection wrapper returned by `GET /api/v1/vault/items`.
#[derive(Debug, Clone, Serialize)]
pub struct VaultItemsListResponse {
    pub items: Vec<VaultItemDto>,
}

/// Single re-encrypted item entry inside `PUT /api/v1/vault/re-encrypt`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReencryptItemRequest {
    pub id: Uuid,
    pub ciphertext: String,
    pub nonce: String,
    pub schema_version: i32,
}

impl fmt::Debug for ReencryptItemRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReencryptItemRequest")
            .field("id", &self.id)
            .field("schema_version", &self.schema_version)
            .field("ciphertext_b64_len", &self.ciphertext.len())
            .field("nonce_b64_len", &self.nonce.len())
            .finish()
    }
}

/// Atomic Master Password change request (`PUT /api/v1/vault/re-encrypt`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReencryptVaultRequest {
    pub expected_key_version: i32,
    pub kdf_algorithm: String,
    pub kdf_params: KdfParamsDto,
    pub kdf_salt: String,
    pub encrypted_sentinel: String,
    pub verification_nonce: String,
    pub items: Vec<ReencryptItemRequest>,
}

impl fmt::Debug for ReencryptVaultRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReencryptVaultRequest")
            .field("expected_key_version", &self.expected_key_version)
            .field("kdf_algorithm", &self.kdf_algorithm)
            .field("kdf_params", &self.kdf_params)
            .field("items_count", &self.items.len())
            .finish()
    }
}
