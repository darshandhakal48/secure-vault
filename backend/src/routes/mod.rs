//! Top-level route assembly.

pub mod activity;
pub mod admin;
pub mod api;
pub mod auth;
pub mod health;
pub mod vault;

use axum::Router;
use tower_http::limit::RequestBodyLimitLayer;

use crate::errors::AppError;
use crate::routes::api::v1_routes;
use crate::routes::health::root_health_routes;
use crate::state::AppState;

/// Assemble all application routes with centralized non-disclosing 404 fallback.
pub fn build_routes(state: AppState) -> Router<AppState> {
    let default_limit = state.settings().request_body_limit_bytes;

    let root_and_fallback = Router::new()
        .merge(root_health_routes())
        .fallback(not_found_fallback)
        .layer(RequestBodyLimitLayer::new(default_limit));

    root_and_fallback.nest("/api/v1", v1_routes(state))
}

async fn not_found_fallback() -> AppError {
    AppError::NotFound
}
