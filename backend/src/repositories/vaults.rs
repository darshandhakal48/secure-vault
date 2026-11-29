//! PostgreSQL persistence operations for `vaults`.

use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::VaultRow;
use crate::repositories::map_sqlx_error;

/// Insert the user's single personal Vault, mapping duplicate-vault violations to `409 CONFLICT`.
#[allow(clippy::too_many_arguments)]
pub async fn create_vault(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    user_id: Uuid,
    kdf_algorithm: &str,
    kdf_params: Value,
    kdf_salt: &[u8],
    encryption_algorithm: &str,
    encrypted_sentinel: &[u8],
    verification_nonce: &[u8],
) -> Result<VaultRow, AppError> {
    sqlx::query_as::<_, VaultRow>(
        "INSERT INTO vaults (
            id, user_id, kdf_algorithm, kdf_params, kdf_salt,
            encryption_algorithm, encrypted_sentinel, verification_nonce, key_version
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1)
         RETURNING id, user_id, kdf_algorithm, kdf_params, kdf_salt,
                   encryption_algorithm, encrypted_sentinel, verification_nonce,
                   key_version, created_at, updated_at",
    )
    .bind(id)
    .bind(user_id)
    .bind(kdf_algorithm)
    .bind(kdf_params)
    .bind(kdf_salt)
    .bind(encryption_algorithm)
    .bind(encrypted_sentinel)
    .bind(verification_nonce)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505") => {
            AppError::Conflict("Vault has already been initialized for this account".to_owned())
        }
        _ => map_sqlx_error(err),
    })
}

/// Fetch a Regular User's vault metadata scoped strictly by `user_id`.
pub async fn find_vault_by_user_id(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Option<VaultRow>, AppError> {
    sqlx::query_as::<_, VaultRow>(
        "SELECT id, user_id, kdf_algorithm, kdf_params, kdf_salt,
                encryption_algorithm, encrypted_sentinel, verification_nonce,
                key_version, created_at, updated_at
         FROM vaults
         WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx_error)
}

/// Lock and fetch the user's vault row `FOR UPDATE` inside an active transaction.
pub async fn find_vault_by_user_id_for_update(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<Option<VaultRow>, AppError> {
    sqlx::query_as::<_, VaultRow>(
        "SELECT id, user_id, kdf_algorithm, kdf_params, kdf_salt,
                encryption_algorithm, encrypted_sentinel, verification_nonce,
                key_version, created_at, updated_at
         FROM vaults
         WHERE user_id = $1
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// Atomically rotate KDF parameters, salt, sentinel, and increment `key_version`.
#[allow(clippy::too_many_arguments)]
pub async fn update_vault_reencryption(
    tx: &mut Transaction<'_, Postgres>,
    vault_id: Uuid,
    user_id: Uuid,
    kdf_algorithm: &str,
    kdf_params: Value,
    kdf_salt: &[u8],
    encryption_algorithm: &str,
    encrypted_sentinel: &[u8],
    verification_nonce: &[u8],
) -> Result<VaultRow, AppError> {
    sqlx::query_as::<_, VaultRow>(
        "UPDATE vaults
         SET kdf_algorithm = $3,
             kdf_params = $4,
             kdf_salt = $5,
             encryption_algorithm = $6,
             encrypted_sentinel = $7,
             verification_nonce = $8,
             key_version = key_version + 1,
             updated_at = NOW()
         WHERE id = $1 AND user_id = $2
         RETURNING id, user_id, kdf_algorithm, kdf_params, kdf_salt,
                   encryption_algorithm, encrypted_sentinel, verification_nonce,
                   key_version, created_at, updated_at",
    )
    .bind(vault_id)
    .bind(user_id)
    .bind(kdf_algorithm)
    .bind(kdf_params)
    .bind(kdf_salt)
    .bind(encryption_algorithm)
    .bind(encrypted_sentinel)
    .bind(verification_nonce)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}
