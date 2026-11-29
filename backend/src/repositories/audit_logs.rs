//! PostgreSQL persistence operations for `audit_logs`.

use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::AuditLogRow;
use crate::repositories::map_sqlx_error;

/// Canonical `server_verified` audit event identifiers.
pub mod event_type {
    pub const USER_REGISTERED: &str = "user_registered";
    pub const LOGIN_SUCCESS: &str = "login_success";
    pub const LOGIN_FAILED: &str = "login_failed";
    pub const LOGOUT: &str = "logout";
    pub const SESSION_REVOKED: &str = "session_revoked";
    pub const ACCOUNT_PASSWORD_CHANGED: &str = "account_password_changed";
    pub const ADMIN_USER_STATUS_CHANGED: &str = "admin_user_status_changed";
    pub const VAULT_INITIALIZED: &str = "vault_initialized";
    pub const VAULT_ITEM_CREATED: &str = "vault_item_created";
    pub const VAULT_ITEM_UPDATED: &str = "vault_item_updated";
    pub const VAULT_ITEM_DELETED: &str = "vault_item_deleted";
    pub const VAULT_REENCRYPTED: &str = "vault_reencrypted";
    pub const RATE_LIMITED: &str = "rate_limited";
}

/// Record a privacy-safe `server_verified` audit event inside an active PostgreSQL transaction.
pub async fn record_server_event(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Option<Uuid>,
    event_type: &str,
    ip_address: Option<IpAddr>,
    metadata: Value,
) -> Result<(), AppError> {
    let ip_net = ip_address.map(IpNet::from);

    sqlx::query(
        "INSERT INTO audit_logs (id, user_id, event_type, event_source, ip_address, metadata)
         VALUES ($1, $2, $3, 'server_verified', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(event_type)
    .bind(ip_net)
    .bind(metadata)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    Ok(())
}

/// Record a best-effort `server_verified` audit event directly on the pool without failing callers.
pub async fn record_server_event_best_effort(
    pool: &PgPool,
    user_id: Option<Uuid>,
    event_type: &str,
    ip_address: Option<IpAddr>,
    metadata: Value,
) {
    let ip_net = ip_address.map(IpNet::from);

    if let Err(err) = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, event_type, event_source, ip_address, metadata)
         VALUES ($1, $2, $3, 'server_verified', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(event_type)
    .bind(ip_net)
    .bind(metadata)
    .execute(pool)
    .await
    {
        tracing::warn!(
            error = %err,
            event_type,
            "failed to persist best-effort server_verified audit event"
        );
    }
}

/// Record an allowlisted `client_reported` lock/unlock event inside a transaction (ADR-0003).
pub async fn record_client_event(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    event_type: &str,
    ip_address: Option<IpAddr>,
    metadata: Value,
) -> Result<AuditLogRow, AppError> {
    let ip_net = ip_address.map(IpNet::from);

    sqlx::query_as::<_, AuditLogRow>(
        "INSERT INTO audit_logs (id, user_id, event_type, event_source, ip_address, metadata)
         VALUES ($1, $2, $3, 'client_reported', $4, $5)
         RETURNING id, user_id, event_type, event_source, ip_address, metadata, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(event_type)
    .bind(ip_net)
    .bind(metadata)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)
}

/// List paginated `audit_logs` rows owned strictly by `user_id` ordered newest first.
pub async fn list_user_activity(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AuditLogRow>, i64), AppError> {
    let rows = sqlx::query_as::<_, AuditLogRow>(
        "SELECT id, user_id, event_type, event_source, ip_address, metadata, created_at
         FROM audit_logs
         WHERE user_id = $1
         ORDER BY created_at DESC, id DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(user_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx_error)?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(map_sqlx_error)?;

    Ok((rows, total))
}
