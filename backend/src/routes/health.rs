//! Health endpoint route definitions.

use axum::Router;
use axum::routing::get;

use crate::handlers::health::{api_health_check, health_check};
use crate::state::AppState;

/// Mount root liveness route (`GET /health`).
pub fn root_health_routes() -> Router<AppState> {
    Router::new().route("/health", get(health_check))
}

/// Mount versioned readiness route (`GET /api/v1/health`).
pub fn api_health_routes() -> Router<AppState> {
    Router::new().route("/health", get(api_health_check))
}
