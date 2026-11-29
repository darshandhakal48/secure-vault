//! PostgreSQL persistence operations for `users`.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::{UserRole, UserRow, UserStatus};
use crate::repositories::map_sqlx_error;

/// Insert a newly registered user account and map unique-email conflicts cleanly.
pub async fn create_user(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    email: &str,
    password_hash: &str,
    role: UserRole,
) -> Result<UserRow, AppError> {
    sqlx::query_as::<_, UserRow>(
        "INSERT INTO users (id, email, password_hash, role, status)
         VALUES ($1, $2, $3, $4, 'active')
         RETURNING id, email, password_hash, role, status, created_at, updated_at",
    )
    .bind(id)
    .bind(email)
    .bind(password_hash)
    .bind(role.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505") => {
            AppError::Conflict("An account with this email already exists".to_owned())
        }
        _ => map_sqlx_error(err),
    })
}

/// Idempotently seed or refresh an administrator account without promoting regular users.
pub async fn upsert_seed_admin(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    email: &str,
    password_hash: &str,
) -> Result<UserRow, AppError> {
    let maybe_existing = sqlx::query_as::<_, UserRow>(
        "SELECT id, email, password_hash, role, status, created_at, updated_at
         FROM users
         WHERE email = $1
         FOR UPDATE",
    )
    .bind(email)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    match maybe_existing {
        Some(existing) if existing.role != UserRole::Admin.as_str() => Err(AppError::Conflict(
            "Seed admin email is already claimed by a non-admin account".to_owned(),
        )),
        Some(existing) => sqlx::query_as::<_, UserRow>(
            "UPDATE users
             SET password_hash = $2, status = 'active', updated_at = NOW()
             WHERE id = $1
             RETURNING id, email, password_hash, role, status, created_at, updated_at",
        )
        .bind(existing.id)
        .bind(password_hash)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_sqlx_error),
        None => create_user(tx, id, email, password_hash, UserRole::Admin).await,
    }
}

/// Look up a user account by normalized email address.
pub async fn find_user_by_email(pool: &PgPool, email: &str) -> Result<Option<UserRow>, AppError> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, email, password_hash, role, status, created_at, updated_at
         FROM users
         WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx_error)
}

/// Lock and fetch a user row by UUID inside an active transaction.
pub async fn find_user_by_id_for_update(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<Option<UserRow>, AppError> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, email, password_hash, role, status, created_at, updated_at
         FROM users
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// Check whether a user currently owns an initialized vault.
pub async fn user_has_vault(pool: &PgPool, user_id: Uuid) -> Result<bool, AppError> {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM vaults WHERE user_id = $1)")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(map_sqlx_error)
}

/// Replace a user's stored Argon2id PHC password hash transactionally.
pub async fn update_password_hash(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    new_password_hash: &str,
) -> Result<bool, AppError> {
    let result = sqlx::query(
        "UPDATE users
         SET password_hash = $2, updated_at = NOW()
         WHERE id = $1",
    )
    .bind(user_id)
    .bind(new_password_hash)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    Ok(result.rows_affected() > 0)
}

/// Update an account's status (`active` or `inactive`) transactionally.
pub async fn update_user_status(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    status: UserStatus,
) -> Result<Option<UserRow>, AppError> {
    sqlx::query_as::<_, UserRow>(
        "UPDATE users
         SET status = $2, updated_at = NOW()
         WHERE id = $1
         RETURNING id, email, password_hash, role, status, created_at, updated_at",
    )
    .bind(user_id)
    .bind(status.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}
