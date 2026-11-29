//! Personal Activity History and allowlisted client-reported event DTOs.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

/// Strictly allowlisted client-reported lock/unlock events (`ADR-0003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientActivityEventType {
    VaultUnlocked,
    VaultLockedManual,
    VaultLockedAuto,
}

impl ClientActivityEventType {
    /// Database `audit_logs.event_type` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultUnlocked => "vault_unlocked",
            Self::VaultLockedManual => "vault_locked_manual",
            Self::VaultLockedAuto => "vault_locked_auto",
        }
    }
}

/// Request body for `POST /api/v1/activity/events` (`ADR-0003`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateActivityEventRequest {
    pub event_type: ClientActivityEventType,
}

/// Query parameters for bounded `GET /api/v1/activity` listing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Single Audit Event item returned by `GET /api/v1/activity` or `POST /api/v1/activity/events`.
#[derive(Debug, Clone, Serialize)]
pub struct ActivityEventDto {
    pub id: Uuid,
    pub event_type: String,
    pub event_source: String,
    pub metadata: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Paginated Activity History response returned by `GET /api/v1/activity`.
#[derive(Debug, Clone, Serialize)]
pub struct ActivityListResponse {
    pub events: Vec<ActivityEventDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}
