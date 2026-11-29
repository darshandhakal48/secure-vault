//! Personal Activity History queries and allowlisted `client_reported` event persistence.

use std::net::IpAddr;

use serde_json::json;

use crate::dto::activity::{
    ActivityEventDto, ActivityListResponse, ActivityQuery, CreateActivityEventRequest,
};
use crate::errors::AppError;
use crate::middleware::auth::AuthenticatedUser;
use crate::models::AuditLogRow;
use crate::repositories::audit_logs::{list_user_activity, record_client_event};
use crate::repositories::{begin_tx, map_sqlx_error};
use crate::state::AppState;
use crate::utils::validation::validate_pagination;

const DEFAULT_ACTIVITY_LIMIT: i64 = 50;
const MAX_ACTIVITY_LIMIT: i64 = 100;

fn audit_row_to_dto(row: AuditLogRow) -> ActivityEventDto {
    ActivityEventDto {
        id: row.id,
        event_type: row.event_type,
        event_source: row.event_source,
        metadata: row.metadata,
        created_at: row.created_at,
    }
}

/// Query bounded Activity History for the authenticated user (`GET /api/v1/activity`).
pub async fn list_activity(
    state: &AppState,
    user: &AuthenticatedUser,
    query: ActivityQuery,
) -> Result<ActivityListResponse, AppError> {
    let (limit, offset) = validate_pagination(
        query.limit,
        query.offset,
        DEFAULT_ACTIVITY_LIMIT,
        MAX_ACTIVITY_LIMIT,
    )?;

    let (rows, total) = list_user_activity(state.db(), user.user_id, limit, offset).await?;
    let events = rows.into_iter().map(audit_row_to_dto).collect();

    Ok(ActivityListResponse {
        events,
        total,
        limit,
        offset,
    })
}

/// Persist an allowlisted `client_reported` lock/unlock event (`POST /api/v1/activity/events`).
pub async fn record_client_activity(
    state: &AppState,
    client_ip: Option<IpAddr>,
    user: &AuthenticatedUser,
    req: CreateActivityEventRequest,
) -> Result<ActivityEventDto, AppError> {
    let mut tx = begin_tx(state.db()).await?;
    let inserted = record_client_event(
        &mut tx,
        user.user_id,
        req.event_type.as_str(),
        client_ip,
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(map_sqlx_error)?;

    Ok(audit_row_to_dto(inserted))
}
