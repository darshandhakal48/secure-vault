//! Centralized HTTP application error definitions and sanitized JSON serialization.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;
use tracing::error;

/// Standard JSON error envelope aligned with `docs/API_CONTRACT.md`.
#[derive(Debug, Serialize)]
pub struct ErrorEnvelope {
    pub success: bool,
    pub error: ErrorBody,
}

/// Machine-readable error code and client-safe summary message.
#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub code: &'static str,
    pub message: String,
}

/// Unified backend error type mapped deterministically to HTTP responses.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("authentication required")]
    Unauthorized,

    #[error("access forbidden: {0}")]
    Forbidden(String),

    #[error("invalid CSRF token")]
    CsrfInvalid,

    #[error("request origin is not permitted")]
    OriginForbidden,

    #[error("resource not found")]
    NotFound,

    #[error("resource conflict: {0}")]
    Conflict(String),

    #[error("request payload exceeds allowed size limit")]
    PayloadTooLarge,

    #[error("request timed out")]
    RequestTimeout,

    #[error("rate limit exceeded")]
    RateLimited,

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("configuration error: {0}")]
    Configuration(String),

    #[error("internal server error: {0}")]
    Internal(String),
}

impl AppError {
    /// Map the error variant to its HTTP status code and machine-readable contract code.
    #[must_use]
    pub const fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Validation(_) => (StatusCode::BAD_REQUEST, "VALIDATION_ERROR"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "FORBIDDEN"),
            Self::CsrfInvalid => (StatusCode::FORBIDDEN, "CSRF_INVALID"),
            Self::OriginForbidden => (StatusCode::FORBIDDEN, "ORIGIN_FORBIDDEN"),
            Self::NotFound => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "CONFLICT"),
            Self::PayloadTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE"),
            Self::RequestTimeout => (StatusCode::REQUEST_TIMEOUT, "REQUEST_TIMEOUT"),
            Self::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED"),
            Self::ServiceUnavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE"),
            Self::Configuration(_) | Self::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR")
            }
        }
    }

    /// Return the sanitized public message safe for HTTP responses.
    #[must_use]
    pub fn public_message(&self) -> String {
        match self {
            Self::Validation(msg) | Self::Forbidden(msg) | Self::Conflict(msg) => msg.clone(),
            Self::Unauthorized => "Authentication required".to_owned(),
            Self::CsrfInvalid => "Invalid or missing CSRF token".to_owned(),
            Self::OriginForbidden => "Request origin is not permitted".to_owned(),
            Self::NotFound => "The requested resource was not found".to_owned(),
            Self::PayloadTooLarge => "Request payload exceeds allowed size limit".to_owned(),
            Self::RequestTimeout => "Request timed out".to_owned(),
            Self::RateLimited => "Too many requests; please try again later".to_owned(),
            Self::ServiceUnavailable(_) => "Database readiness check failed".to_owned(),
            Self::Configuration(_) | Self::Internal(_) => "An unexpected error occurred".to_owned(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();

        if status.is_server_error() {
            error!(error_code = code, detail = %self, "Backend error encountered");
        }

        let body = ErrorEnvelope {
            success: false,
            error: ErrorBody {
                code,
                message: self.public_message(),
            },
        };

        (status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use serde_json::Value;

    use super::*;

    async fn decode_error(err: AppError) -> (StatusCode, Value) {
        let response = err.into_response();
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body collects")
            .to_bytes();
        let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
        (status, json)
    }

    #[tokio::test]
    async fn sanitizes_internal_configuration_and_unavailable_errors() {
        let canary = ["test", "_dsn_", "canary"].concat();
        let secret_detail = format!("postgres://user:{canary}@db:5432/app failed constraint");
        for err in [
            AppError::Internal(secret_detail.clone()),
            AppError::ServiceUnavailable(secret_detail.clone()),
        ] {
            let (status, json) = decode_error(err).await;
            assert!(status.is_server_error());
            assert_eq!(json["success"], false);
            assert!(!json.to_string().contains(&canary));
            assert!(!json.to_string().contains("postgres://"));
        }
    }

    #[tokio::test]
    async fn maps_contract_error_codes_and_statuses() {
        let cases = [
            (
                AppError::Validation("invalid field".to_owned()),
                StatusCode::BAD_REQUEST,
                "VALIDATION_ERROR",
            ),
            (
                AppError::Unauthorized,
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
            ),
            (
                AppError::Forbidden("admin cannot own vault".to_owned()),
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
            ),
            (AppError::CsrfInvalid, StatusCode::FORBIDDEN, "CSRF_INVALID"),
            (
                AppError::OriginForbidden,
                StatusCode::FORBIDDEN,
                "ORIGIN_FORBIDDEN",
            ),
            (AppError::NotFound, StatusCode::NOT_FOUND, "NOT_FOUND"),
            (
                AppError::Conflict("duplicate id".to_owned()),
                StatusCode::CONFLICT,
                "CONFLICT",
            ),
            (
                AppError::PayloadTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
            ),
            (
                AppError::RequestTimeout,
                StatusCode::REQUEST_TIMEOUT,
                "REQUEST_TIMEOUT",
            ),
            (
                AppError::RateLimited,
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
            ),
            (
                AppError::ServiceUnavailable("db down".to_owned()),
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
            ),
        ];

        for (err, expected_status, expected_code) in cases {
            let (status, json) = decode_error(err).await;
            assert_eq!(status, expected_status);
            assert_eq!(json["success"], false);
            assert_eq!(json["error"]["code"], expected_code);
        }
    }
}
