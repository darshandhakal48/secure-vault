//! PostgreSQL persistence operations for opaque encrypted `vault_items`.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::VaultItemRow;
use crate::repositories::map_sqlx_error;

/// Insert an encrypted Vault Item bound by composite FK `(vault_id, user_id)`.
pub async fn create_vault_item(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    vault_id: Uuid,
    user_id: Uuid,
    ciphertext: &[u8],
    nonce: &[u8],
    schema_version: i32,
) -> Result<VaultItemRow, AppError> {
    sqlx::query_as::<_, VaultItemRow>(
        "INSERT INTO vault_items (id, vault_id, user_id, ciphertext, nonce, schema_version)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, vault_id, user_id, ciphertext, nonce, schema_version, created_at, updated_at",
    )
    .bind(id)
    .bind(vault_id)
    .bind(user_id)
    .bind(ciphertext)
    .bind(nonce)
    .bind(schema_version)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505") => {
            AppError::Conflict("Vault item ID already exists".to_owned())
        }
        _ => map_sqlx_error(err),
    })
}

/// Retrieve bounded encrypted Vault Items owned strictly by `user_id` using deterministic ordering.
pub async fn list_vault_items_by_user(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
    offset: i64,
) -> Result<Vec<VaultItemRow>, AppError> {
    sqlx::query_as::<_, VaultItemRow>(
        "SELECT id, vault_id, user_id, ciphertext, nonce, schema_version, created_at, updated_at
         FROM vault_items
         WHERE user_id = $1
         ORDER BY updated_at DESC, id ASC
         LIMIT $2 OFFSET $3",
    )
    .bind(user_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx_error)
}

/// Fetch a single encrypted Vault Item scoped strictly by both `id` AND `user_id`.
pub async fn find_vault_item_by_id_and_user(
    pool: &PgPool,
    item_id: Uuid,
    user_id: Uuid,
) -> Result<Option<VaultItemRow>, AppError> {
    sqlx::query_as::<_, VaultItemRow>(
        "SELECT id, vault_id, user_id, ciphertext, nonce, schema_version, created_at, updated_at
         FROM vault_items
         WHERE id = $1 AND user_id = $2",
    )
    .bind(item_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx_error)
}

/// Update an existing encrypted Vault Item scoped strictly by `id` AND `user_id`.
pub async fn update_vault_item(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
    user_id: Uuid,
    ciphertext: &[u8],
    nonce: &[u8],
    schema_version: i32,
) -> Result<Option<VaultItemRow>, AppError> {
    sqlx::query_as::<_, VaultItemRow>(
        "UPDATE vault_items
         SET ciphertext = $3,
             nonce = $4,
             schema_version = $5,
             updated_at = NOW()
         WHERE id = $1 AND user_id = $2
         RETURNING id, vault_id, user_id, ciphertext, nonce, schema_version, created_at, updated_at",
    )
    .bind(item_id)
    .bind(user_id)
    .bind(ciphertext)
    .bind(nonce)
    .bind(schema_version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// Delete an encrypted Vault Item scoped strictly by `id` AND `user_id`.
pub async fn delete_vault_item(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
    user_id: Uuid,
) -> Result<Option<VaultItemRow>, AppError> {
    sqlx::query_as::<_, VaultItemRow>(
        "DELETE FROM vault_items
         WHERE id = $1 AND user_id = $2
         RETURNING id, vault_id, user_id, ciphertext, nonce, schema_version, created_at, updated_at",
    )
    .bind(item_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// Lock all item IDs belonging to `(vault_id, user_id)` in deterministic UUID order for re-encryption.
pub async fn lock_vault_item_ids_for_update(
    tx: &mut Transaction<'_, Postgres>,
    vault_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<Uuid>, AppError> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id
         FROM vault_items
         WHERE vault_id = $1 AND user_id = $2
         ORDER BY id ASC
         FOR UPDATE",
    )
    .bind(vault_id)
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// Update a single re-encrypted item inside a locked re-encryption transaction.
pub async fn update_reencrypted_item(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
    vault_id: Uuid,
    user_id: Uuid,
    ciphertext: &[u8],
    nonce: &[u8],
    schema_version: i32,
) -> Result<bool, AppError> {
    let result = sqlx::query(
        "UPDATE vault_items
         SET ciphertext = $4,
             nonce = $5,
             schema_version = $6,
             updated_at = NOW()
         WHERE id = $1 AND vault_id = $2 AND user_id = $3",
    )
    .bind(item_id)
    .bind(vault_id)
    .bind(user_id)
    .bind(ciphertext)
    .bind(nonce)
    .bind(schema_version)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    Ok(result.rows_affected() == 1)
}
