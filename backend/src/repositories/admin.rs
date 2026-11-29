//! Parameterized PostgreSQL read queries supporting Administrator dashboard, users, and security events.

use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::{AuditLogRow, UserStatus};
use crate::repositories::map_sqlx_error;

/// Aggregate non-sensitive counts computed directly inside PostgreSQL.
#[derive(Debug, Clone, FromRow)]
pub struct AdminDashboardCountsRow {
    pub total_users: i64,
    pub active_users: i64,
    pub inactive_users: i64,
    pub initialized_vaults: i64,
    pub total_vault_items: i64,
    pub failed_logins_24h: i64,
    pub rate_limit_events_24h: i64,
}

/// Read-only user projection omitting `password_hash` and vault secrets.
#[derive(Debug, Clone, FromRow)]
pub struct AdminUserListRow {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    pub status: String,
    pub has_vault: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Query aggregate counts for `GET /api/v1/admin/dashboard`.
pub async fn fetch_admin_dashboard_counts(
    pool: &PgPool,
) -> Result<AdminDashboardCountsRow, AppError> {
    sqlx::query_as::<_, AdminDashboardCountsRow>(
        "SELECT
            (SELECT COUNT(*) FROM users)::bigint AS total_users,
            (SELECT COUNT(*) FROM users WHERE status = 'active')::bigint AS active_users,
            (SELECT COUNT(*) FROM users WHERE status = 'inactive')::bigint AS inactive_users,
            (SELECT COUNT(*) FROM vaults)::bigint AS initialized_vaults,
            (SELECT COUNT(*) FROM vault_items)::bigint AS total_vault_items,
            (SELECT COUNT(*) FROM audit_logs
             WHERE event_source = 'server_verified'
               AND event_type = 'login_failed'
               AND created_at >= NOW() - INTERVAL '24 hours')::bigint AS failed_logins_24h,
            (SELECT COUNT(*) FROM audit_logs
             WHERE event_source = 'server_verified'
               AND event_type = 'rate_limited'
               AND created_at >= NOW() - INTERVAL '24 hours')::bigint AS rate_limit_events_24h",
    )
    .fetch_one(pool)
    .await
    .map_err(map_sqlx_error)
}

/// Query paginated Account summaries filtered safely by normalized email substring and status.
pub async fn list_admin_users(
    pool: &PgPool,
    search: Option<&str>,
    status: Option<UserStatus>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AdminUserListRow>, i64), AppError> {
    let status_filter = status.map(|value| value.as_str().to_owned());

    let rows = sqlx::query_as::<_, AdminUserListRow>(
        "SELECT
            u.id,
            u.email,
            u.role,
            u.status,
            EXISTS(SELECT 1 FROM vaults v WHERE v.user_id = u.id) AS has_vault,
            u.created_at,
            u.updated_at
         FROM users u
         WHERE ($1::text IS NULL OR strpos(u.email, $1) > 0)
           AND ($2::text IS NULL OR u.status = $2)
         ORDER BY u.created_at DESC, u.id DESC
         LIMIT $3 OFFSET $4",
    )
    .bind(search)
    .bind(status_filter.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx_error)?;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM users u
         WHERE ($1::text IS NULL OR strpos(u.email, $1) > 0)
           AND ($2::text IS NULL OR u.status = $2)",
    )
    .bind(search)
    .bind(status_filter.as_deref())
    .fetch_one(pool)
    .await
    .map_err(map_sqlx_error)?;

    Ok((rows, total))
}

/// Query strictly `server_verified` audit rows (`client_reported` events excluded per ADR-0003).
pub async fn list_server_security_events(
    pool: &PgPool,
    event_type: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AuditLogRow>, i64), AppError> {
    let rows = sqlx::query_as::<_, AuditLogRow>(
        "SELECT id, user_id, event_type, event_source, ip_address, metadata, created_at
         FROM audit_logs
         WHERE event_source = 'server_verified'
           AND ($1::text IS NULL OR event_type = $1)
         ORDER BY created_at DESC, id DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(event_type)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx_error)?;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM audit_logs
         WHERE event_source = 'server_verified'
           AND ($1::text IS NULL OR event_type = $1)",
    )
    .bind(event_type)
    .fetch_one(pool)
    .await
    .map_err(map_sqlx_error)?;

    Ok((rows, total))
}
