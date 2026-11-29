//! Axum application assembly and deliberate HTTP middleware layering.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderName, HeaderValue, Method};
use tower_http::cors::CorsLayer;
use tower_http::sensitive_headers::{
    SetSensitiveRequestHeadersLayer, SetSensitiveResponseHeadersLayer,
};
use tower_http::timeout::TimeoutLayer;

use crate::errors::AppError;
use crate::middleware::error_envelope::normalize_middleware_error_response;
use crate::middleware::logging::structured_request_logging;
use crate::middleware::request_id::request_id_middleware;
use crate::middleware::security_headers::{
    cache_control_layer, content_type_options_layer, frame_options_layer, permissions_policy_layer,
    referrer_policy_layer, sensitive_request_headers, sensitive_response_headers,
};
use crate::routes::build_routes;
use crate::state::AppState;

/// Build the complete Axum [`Router`] with state, versioned routes, and defensive middleware.
pub fn build_router(state: AppState) -> Result<Router, AppError> {
    let settings = state.settings();

    let origin_header: HeaderValue = settings
        .allowed_origin
        .parse()
        .map_err(|_| AppError::Configuration("invalid ALLOWED_ORIGIN header value".to_owned()))?;

    let cors = CorsLayer::new()
        .allow_origin(origin_header)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([
            ACCEPT,
            CONTENT_TYPE,
            HeaderName::from_static("x-csrf-token"),
        ])
        .allow_credentials(true);

    let req_sensitive: Arc<[HeaderName]> = Arc::new(sensitive_request_headers());
    let res_sensitive: Arc<[HeaderName]> = Arc::new(sensitive_response_headers());

    let router = build_routes(state.clone())
        .with_state(state.clone())
        // Timeouts & normalized error envelopes wrap all route body limits cleanly
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(settings.request_timeout_secs),
        ))
        .layer(middleware::from_fn(normalize_middleware_error_response))
        // Security headers & strict single-origin CORS apply to all responses
        .layer(cors)
        .layer(content_type_options_layer())
        .layer(frame_options_layer())
        .layer(referrer_policy_layer())
        .layer(cache_control_layer())
        .layer(permissions_policy_layer())
        // Correlation ID + safe request completion logging
        .layer(middleware::from_fn(structured_request_logging))
        .layer(middleware::from_fn(request_id_middleware))
        // Outermost: mark sensitive headers before any trace/debug inspection
        .layer(SetSensitiveResponseHeadersLayer::from_shared(res_sensitive))
        .layer(SetSensitiveRequestHeadersLayer::from_shared(req_sensitive));

    Ok(router)
}
