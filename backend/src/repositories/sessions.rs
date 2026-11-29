//! PostgreSQL persistence operations for revocable `sessions`.

use sqlx::{FromRow, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::{SessionRow, UserRole, UserStatus};
use crate::repositories::map_sqlx_error;

/// Server-verified session and user state fetched on authenticated requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSessionRecord {
    pub user_id: Uuid,
    pub email: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub created_at: OffsetDateTime,
    pub token_id: Uuid,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub has_vault: bool,
}

#[derive(FromRow)]
struct RawVerifiedSessionRow {
    user_id: Uuid,
    email: String,
    role: String,
    status: String,
    created_at: OffsetDateTime,
    token_id: Uuid,
    expires_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
    has_vault: bool,
}

/// Persist a newly minted session keyed by JWT `jti` (`token_id`).
pub async fn create_session(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    user_id: Uuid,
    token_id: Uuid,
    expires_at: OffsetDateTime,
) -> Result<SessionRow, AppError> {
    sqlx::query_as::<_, SessionRow>(
        "INSERT INTO sessions (id, user_id, token_id, expires_at)
         VALUES ($1, $2, $3, $4)
         RETURNING id, user_id, token_id, expires_at, revoked_at, created_at",
    )
    .bind(id)
    .bind(user_id)
    .bind(token_id)
    .bind(expires_at)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// Look up the authoritative session + user record matching `(user_id, token_id)`.
pub async fn find_verified_session(
    pool: &PgPool,
    user_id: Uuid,
    token_id: Uuid,
) -> Result<Option<VerifiedSessionRecord>, AppError> {
    let raw = sqlx::query_as::<_, RawVerifiedSessionRow>(
        "SELECT
            u.id AS user_id,
            u.email,
            u.role,
            u.status,
            u.created_at,
            s.token_id,
            s.expires_at,
            s.revoked_at,
            EXISTS(SELECT 1 FROM vaults v WHERE v.user_id = u.id) AS has_vault
         FROM sessions s
         INNER JOIN users u ON u.id = s.user_id
         WHERE s.token_id = $1 AND u.id = $2",
    )
    .bind(token_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx_error)?;

    let Some(row) = raw else {
        return Ok(None);
    };

    let role = UserRole::try_from(row.role.as_str())?;
    let status = UserStatus::try_from(row.status.as_str())?;
    let has_vault = role == UserRole::User && row.has_vault;

    Ok(Some(VerifiedSessionRecord {
        user_id: row.user_id,
        email: row.email,
        role,
        status,
        created_at: row.created_at,
        token_id: row.token_id,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
        has_vault,
    }))
}

/// List recent sessions owned by `user_id` ordered newest first.
pub async fn list_user_sessions(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
) -> Result<Vec<SessionRow>, AppError> {
    sqlx::query_as::<_, SessionRow>(
        "SELECT id, user_id, token_id, expires_at, revoked_at, created_at
         FROM sessions
         WHERE user_id = $1
         ORDER BY created_at DESC
         LIMIT $2",
    )
    .bind(user_id)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx_error)
}

/// Revoke a single active session identified by its JWT `token_id` (`jti`).
pub async fn revoke_session_by_token_id(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    token_id: Uuid,
) -> Result<Option<Uuid>, AppError> {
    sqlx::query_scalar::<_, Uuid>(
        "UPDATE sessions
         SET revoked_at = NOW()
         WHERE user_id = $1 AND token_id = $2 AND revoked_at IS NULL
         RETURNING id",
    )
    .bind(user_id)
    .bind(token_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// Revoke an owned session by `sessions.id` (returns `None` if absent or cross-user).
///
/// Returns `(row, newly_revoked)` so already-revoked own sessions remain idempotent without
/// leaking cross-user session existence.
pub async fn revoke_session_by_id(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    session_id: Uuid,
) -> Result<Option<(SessionRow, bool)>, AppError> {
    let existing = sqlx::query_as::<_, SessionRow>(
        "SELECT id, user_id, token_id, expires_at, revoked_at, created_at
         FROM sessions
         WHERE id = $1 AND user_id = $2
         FOR UPDATE",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let Some(row) = existing else {
        return Ok(None);
    };

    if row.revoked_at.is_some() {
        return Ok(Some((row, false)));
    }

    let updated = sqlx::query_as::<_, SessionRow>(
        "UPDATE sessions
         SET revoked_at = NOW()
         WHERE id = $1 AND user_id = $2
         RETURNING id, user_id, token_id, expires_at, revoked_at, created_at",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    Ok(Some((updated, true)))
}

/// Revoke all unrevoked sessions owned by `user_id` and return the count revoked.
pub async fn revoke_all_user_sessions(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<u64, AppError> {
    let result = sqlx::query(
        "UPDATE sessions
         SET revoked_at = NOW()
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    Ok(result.rows_affected())
}
