//! Personal Activity History and allowlisted client-reported event HTTP handlers.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;

use crate::dto::ApiResponse;
use crate::dto::activity::{
    ActivityEventDto, ActivityListResponse, ActivityQuery, CreateActivityEventRequest,
};
use crate::errors::AppError;
use crate::middleware::auth::{AuthenticatedUser, RequireRegularUser};
use crate::services::activity as activity_service;
use crate::state::AppState;
use crate::utils::extractors::{OptionalClientIp, ValidatedJson, ValidatedQuery};

/// List personal Activity History (`server_verified` and `client_reported`) (`GET /api/v1/activity`).
pub async fn list_activity(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    ValidatedQuery(query): ValidatedQuery<ActivityQuery>,
) -> Result<Json<ApiResponse<ActivityListResponse>>, AppError> {
    let history = activity_service::list_activity(&state, &user, query).await?;
    Ok(Json(ApiResponse::ok(
        history,
        "Activity history retrieved successfully",
    )))
}

/// Record an allowlisted `client_reported` lock/unlock event (`POST /api/v1/activity/events`).
pub async fn record_client_event(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedJson(payload): ValidatedJson<CreateActivityEventRequest>,
) -> Result<(StatusCode, Json<ApiResponse<ActivityEventDto>>), AppError> {
    let recorded =
        activity_service::record_client_activity(&state, client_ip, &user, payload).await?;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::ok(recorded, "Activity event recorded")),
    ))
}
