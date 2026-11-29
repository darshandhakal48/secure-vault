//! Administrator dashboard, user listing, and server-verified security event DTOs.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{UserRole, UserStatus};

/// Non-sensitive system-wide counts returned by `GET /api/v1/admin/dashboard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminDashboardResponse {
    pub total_users: i64,
    pub active_users: i64,
    pub inactive_users: i64,
    pub initialized_vaults: i64,
    pub total_vault_items: i64,
    pub failed_logins_24h: i64,
    pub rate_limit_events_24h: i64,
}

/// Query parameters accepted by `GET /api/v1/admin/users`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminUsersQuery {
    pub search: Option<String>,
    pub status: Option<UserStatus>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Non-sensitive Account summary row returned inside `GET /api/v1/admin/users` (never contains hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminUserSummaryDto {
    pub id: Uuid,
    pub email: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub has_vault: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Paginated user listing returned by `GET /api/v1/admin/users`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminUsersListResponse {
    pub users: Vec<AdminUserSummaryDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Query parameters accepted by `GET /api/v1/admin/security-events`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSecurityEventsQuery {
    pub event_type: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Server-verified Security Event returned by `GET /api/v1/admin/security-events`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminSecurityEventDto {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub event_type: String,
    pub ip_address: Option<String>,
    pub metadata: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Paginated server-verified Security Events feed returned by `GET /api/v1/admin/security-events`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminSecurityEventsListResponse {
    pub events: Vec<AdminSecurityEventDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}
