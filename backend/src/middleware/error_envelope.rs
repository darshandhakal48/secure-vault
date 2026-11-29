//! Normalizes empty middleware rejections (413 Payload Too Large, 408 Request Timeout)
//! into the standard JSON `ErrorEnvelope`.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::errors::AppError;

/// Wrap bare `413` / `408` responses emitted by Tower HTTP layers into standard JSON envelopes.
pub async fn normalize_middleware_error_response(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let is_json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"));

    if is_json {
        return response;
    }

    match response.status() {
        StatusCode::PAYLOAD_TOO_LARGE => AppError::PayloadTooLarge.into_response(),
        StatusCode::REQUEST_TIMEOUT => AppError::RequestTimeout.into_response(),
        _ => response,
    }
}
