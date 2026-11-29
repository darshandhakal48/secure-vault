//! Versioned `/api/v1` router composition.
//!
//! All `/api/v1/*` routes enforce strict `Origin` + HMAC CSRF protection on mutations.
//! `PUT /api/v1/vault/re-encrypt` carries an isolated `2 MiB` body cap while every
//! remaining endpoint stays bounded by `settings.request_body_limit_bytes` (`64 KiB` default).

use axum::{Router, middleware};
use tower_http::limit::RequestBodyLimitLayer;

use crate::errors::AppError;
use crate::middleware::csrf::csrf_and_origin_guard;
use crate::middleware::rate_limit::rate_limit_middleware;
use crate::routes::activity::activity_routes;
use crate::routes::admin::admin_routes;
use crate::routes::auth::auth_routes;
use crate::routes::health::api_health_routes;
use crate::routes::vault::vault_routes;
use crate::state::AppState;

/// Build the `/api/v1` router tree with route-appropriate body limits and CSRF/Origin protection.
pub fn v1_routes(state: AppState) -> Router<AppState> {
    let default_limit = state.settings().request_body_limit_bytes;

    let default_limited = Router::new()
        .merge(api_health_routes())
        .nest("/auth", auth_routes())
        .nest("/admin", admin_routes())
        .nest("/activity", activity_routes())
        .fallback(api_not_found_fallback)
        .layer(RequestBodyLimitLayer::new(default_limit));

    default_limited
        .nest("/vault", vault_routes(default_limit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            csrf_and_origin_guard,
        ))
        .layer(middleware::from_fn_with_state(state, rate_limit_middleware))
}

async fn api_not_found_fallback() -> AppError {
    AppError::NotFound
}
