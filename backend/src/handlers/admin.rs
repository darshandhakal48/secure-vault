//! Administrative HTTP handlers (`GET /admin/*`, `PATCH /admin/users/{id}/status`).

use axum::Json;
use axum::extract::State;
use uuid::Uuid;

use crate::dto::ApiResponse;
use crate::dto::admin::{
    AdminDashboardResponse, AdminSecurityEventsListResponse, AdminSecurityEventsQuery,
    AdminUsersListResponse, AdminUsersQuery,
};
use crate::dto::auth::{AdminUserStatusResponse, UpdateUserStatusRequest};
use crate::errors::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::admin as admin_service;
use crate::services::auth as auth_service;
use crate::state::AppState;
use crate::utils::extractors::{OptionalClientIp, ValidatedJson, ValidatedPath, ValidatedQuery};

/// Fetch aggregate system metrics containing zero credential content (`GET /api/v1/admin/dashboard`).
pub async fn get_dashboard(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
) -> Result<Json<ApiResponse<AdminDashboardResponse>>, AppError> {
    let summary = admin_service::get_dashboard(&state).await?;
    Ok(Json(ApiResponse::ok(
        summary,
        "Admin dashboard retrieved successfully",
    )))
}

/// List Account summaries for Administrators without password hashes (`GET /api/v1/admin/users`).
pub async fn list_users(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
    ValidatedQuery(query): ValidatedQuery<AdminUsersQuery>,
) -> Result<Json<ApiResponse<AdminUsersListResponse>>, AppError> {
    let users = admin_service::list_users(&state, query).await?;
    Ok(Json(ApiResponse::ok(
        users,
        "Admin users retrieved successfully",
    )))
}

/// List server-verified Security Events (`GET /api/v1/admin/security-events`, ADR-0003).
pub async fn list_security_events(
    State(state): State<AppState>,
    RequireAdmin(_admin): RequireAdmin,
    ValidatedQuery(query): ValidatedQuery<AdminSecurityEventsQuery>,
) -> Result<Json<ApiResponse<AdminSecurityEventsListResponse>>, AppError> {
    let events = admin_service::list_security_events(&state, query).await?;
    Ok(Json(ApiResponse::ok(
        events,
        "Security events retrieved successfully",
    )))
}

/// Activate or deactivate another user account (`PATCH /api/v1/admin/users/{id}/status`).
pub async fn update_user_status(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    RequireAdmin(admin): RequireAdmin,
    ValidatedPath(target_user_id): ValidatedPath<Uuid>,
    ValidatedJson(payload): ValidatedJson<UpdateUserStatusRequest>,
) -> Result<Json<ApiResponse<AdminUserStatusResponse>>, AppError> {
    let result = auth_service::admin_update_user_status(
        &state,
        client_ip,
        &admin,
        target_user_id,
        payload.status,
    )
    .await?;

    Ok(Json(ApiResponse::ok(result, "User account status updated")))
}
