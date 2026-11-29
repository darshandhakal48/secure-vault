//! Administrator query services enforcing validated filters, bounds, and server-verified separation.

use crate::dto::admin::{
    AdminDashboardResponse, AdminSecurityEventDto, AdminSecurityEventsListResponse,
    AdminSecurityEventsQuery, AdminUserSummaryDto, AdminUsersListResponse, AdminUsersQuery,
};
use crate::errors::AppError;
use crate::models::{UserRole, UserStatus};
use crate::repositories::admin::{
    fetch_admin_dashboard_counts, list_admin_users, list_server_security_events,
};
use crate::state::AppState;
use crate::utils::validation::validate_pagination;

const DEFAULT_ADMIN_USERS_LIMIT: i64 = 25;
const MAX_ADMIN_USERS_LIMIT: i64 = 100;
const DEFAULT_ADMIN_EVENTS_LIMIT: i64 = 50;
const MAX_ADMIN_EVENTS_LIMIT: i64 = 100;
const MAX_SEARCH_CHARS: usize = 254;
const MAX_EVENT_TYPE_CHARS: usize = 64;

fn normalize_user_search(raw: Option<String>) -> Result<Option<String>, AppError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SEARCH_CHARS {
        return Err(AppError::Validation(format!(
            "search must not exceed {MAX_SEARCH_CHARS} characters"
        )));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

fn normalize_event_type_filter(raw: Option<String>) -> Result<Option<String>, AppError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_EVENT_TYPE_CHARS {
        return Err(AppError::Validation(format!(
            "event_type must not exceed {MAX_EVENT_TYPE_CHARS} characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(AppError::Validation(
            "event_type filter contains invalid characters".to_owned(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Fetch aggregate non-sensitive dashboard counts for Administrators.
pub async fn get_dashboard(state: &AppState) -> Result<AdminDashboardResponse, AppError> {
    let counts = fetch_admin_dashboard_counts(state.db()).await?;
    Ok(AdminDashboardResponse {
        total_users: counts.total_users,
        active_users: counts.active_users,
        inactive_users: counts.inactive_users,
        initialized_vaults: counts.initialized_vaults,
        total_vault_items: counts.total_vault_items,
        failed_logins_24h: counts.failed_logins_24h,
        rate_limit_events_24h: counts.rate_limit_events_24h,
    })
}

/// List Account summaries safely filtered and paginated for Administrators.
pub async fn list_users(
    state: &AppState,
    query: AdminUsersQuery,
) -> Result<AdminUsersListResponse, AppError> {
    let search = normalize_user_search(query.search)?;
    let (limit, offset) = validate_pagination(
        query.limit,
        query.offset,
        DEFAULT_ADMIN_USERS_LIMIT,
        MAX_ADMIN_USERS_LIMIT,
    )?;

    let (rows, total) =
        list_admin_users(state.db(), search.as_deref(), query.status, limit, offset).await?;

    let users = rows
        .into_iter()
        .map(|row| {
            let role = UserRole::try_from(row.role.as_str())?;
            let status = UserStatus::try_from(row.status.as_str())?;
            Ok(AdminUserSummaryDto {
                id: row.id,
                email: row.email,
                role,
                status,
                has_vault: row.has_vault,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;

    Ok(AdminUsersListResponse {
        users,
        total,
        limit,
        offset,
    })
}

/// List strictly `server_verified` Security Events for Administrators (`ADR-0003`).
pub async fn list_security_events(
    state: &AppState,
    query: AdminSecurityEventsQuery,
) -> Result<AdminSecurityEventsListResponse, AppError> {
    let event_type = normalize_event_type_filter(query.event_type)?;
    let (limit, offset) = validate_pagination(
        query.limit,
        query.offset,
        DEFAULT_ADMIN_EVENTS_LIMIT,
        MAX_ADMIN_EVENTS_LIMIT,
    )?;

    let (rows, total) =
        list_server_security_events(state.db(), event_type.as_deref(), limit, offset).await?;

    let events = rows
        .into_iter()
        .map(|row| AdminSecurityEventDto {
            id: row.id,
            user_id: row.user_id,
            event_type: row.event_type,
            ip_address: row.ip_address.map(|ip| ip.addr().to_string()),
            metadata: row.metadata,
            created_at: row.created_at,
        })
        .collect();

    Ok(AdminSecurityEventsListResponse {
        events,
        total,
        limit,
        offset,
    })
}
