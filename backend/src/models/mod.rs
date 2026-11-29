//! Typed PostgreSQL entity structs mapped to `0001_initial_schema.sql`.
//!
//! Zero-plaintext invariant: `VaultItemRow` stores opaque encrypted bytes only.

use std::fmt;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::errors::AppError;

/// Canonical account authorization role stored in `users.role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    User,
    Admin,
}

impl UserRole {
    /// Wire/database lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for UserRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<&str> for UserRole {
    type Error = AppError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "user" => Ok(Self::User),
            "admin" => Ok(Self::Admin),
            other => Err(AppError::Internal(format!(
                "invalid user role stored in database: {other}"
            ))),
        }
    }
}

/// Canonical account lifecycle status stored in `users.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    Active,
    Inactive,
}

impl UserStatus {
    /// Wire/database lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
        }
    }
}

impl fmt::Display for UserStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<&str> for UserStatus {
    type Error = AppError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "active" => Ok(Self::Active),
            "inactive" => Ok(Self::Inactive),
            other => Err(AppError::Internal(format!(
                "invalid user status stored in database: {other}"
            ))),
        }
    }
}

/// Row representation for the `users` table.
#[derive(Clone, PartialEq, Eq, FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub password_hash: String,
    pub role: String,
    pub status: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl UserRow {
    /// Parse `users.role` into the canonical [`UserRole`] enum.
    pub fn role_enum(&self) -> Result<UserRole, AppError> {
        UserRole::try_from(self.role.as_str())
    }

    /// Parse `users.status` into the canonical [`UserStatus`] enum.
    pub fn status_enum(&self) -> Result<UserStatus, AppError> {
        UserStatus::try_from(self.status.as_str())
    }
}

impl fmt::Debug for UserRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRow")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.role)
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Row representation for the `vaults` table.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct VaultRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub kdf_algorithm: String,
    pub kdf_params: Value,
    pub kdf_salt: Vec<u8>,
    pub encryption_algorithm: String,
    pub encrypted_sentinel: Vec<u8>,
    pub verification_nonce: Vec<u8>,
    pub key_version: i32,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Row representation for the `vault_items` table (opaque encrypted payloads only).
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct VaultItemRow {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub user_id: Uuid,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub schema_version: i32,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Row representation for the `sessions` table.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_id: Uuid,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

/// Row representation for the `audit_logs` table.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct AuditLogRow {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub event_type: String,
    pub event_source: String,
    pub ip_address: Option<IpNet>,
    pub metadata: Value,
    pub created_at: OffsetDateTime,
}
