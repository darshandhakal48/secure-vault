//! Standardized API response envelopes and foundation data transfer objects.

pub mod activity;
pub mod admin;
pub mod auth;
pub mod vault;

use serde::Serialize;

/// Standard success response envelope aligned with `docs/API_CONTRACT.md`.
#[derive(Debug, Serialize)]
pub struct ApiResponse<T: Serialize> {
    pub success: bool,
    pub data: T,
    pub message: &'static str,
}

impl<T: Serialize> ApiResponse<T> {
    /// Construct a standard success response payload.
    #[must_use]
    pub const fn ok(data: T, message: &'static str) -> Self {
        Self {
            success: true,
            data,
            message,
        }
    }
}

/// Process liveness payload returned by `GET /health` with zero internal configuration leakage.
#[derive(Debug, Serialize)]
pub struct HealthStatus {
    pub status: &'static str,
    pub service: &'static str,
}

/// Versioned readiness payload returned by `GET /api/v1/health`.
#[derive(Debug, Serialize)]
pub struct ApiHealthStatus {
    pub status: &'static str,
    pub service: &'static str,
    pub database: &'static str,
}
