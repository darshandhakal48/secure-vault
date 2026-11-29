//! Health check HTTP handlers.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;

use crate::database::health::check_readiness;
use crate::dto::{ApiHealthStatus, ApiResponse, HealthStatus};
use crate::errors::AppError;
use crate::state::AppState;

/// Lightweight process liveness check (`GET /health`), independent of PostgreSQL.
pub async fn health_check(
    State(state): State<AppState>,
) -> (StatusCode, Json<ApiResponse<HealthStatus>>) {
    let payload = HealthStatus {
        status: "ok",
        service: state.metadata().service_name,
    };

    (
        StatusCode::OK,
        Json(ApiResponse::ok(payload, "Service is healthy")),
    )
}

/// Versioned readiness check (`GET /api/v1/health`) backed by PostgreSQL connectivity.
pub async fn api_health_check(
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<ApiResponse<ApiHealthStatus>>), AppError> {
    check_readiness(state.db()).await?;

    let payload = ApiHealthStatus {
        status: "ok",
        service: state.metadata().service_name,
        database: "ok",
    };

    Ok((
        StatusCode::OK,
        Json(ApiResponse::ok(payload, "Service is healthy")),
    ))
}
