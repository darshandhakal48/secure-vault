//! Safe structured request completion logging.
//!
//! Logs only request correlation ID, HTTP method, URI path (omitting query strings),
//! response status code, and latency. Never logs headers, cookies, or request/response bodies.

use std::time::Instant;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use tracing::info;

use crate::middleware::request_id::RequestId;

/// Emit a structured request completion event after downstream layers finish.
pub async fn structured_request_logging(request: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let request_id = request
        .extensions()
        .get::<RequestId>()
        .map_or_else(|| "missing".to_owned(), |id| id.as_str().to_owned());

    let response = next.run(request).await;
    let status = response.status().as_u16();
    let latency_ms = start.elapsed().as_millis();

    info!(
        request_id = %request_id,
        method = %method,
        path = %path,
        status = status,
        latency_ms = latency_ms,
        "HTTP request completed"
    );

    response
}
