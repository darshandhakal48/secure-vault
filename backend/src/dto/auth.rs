//! Authentication, session, and admin status request/response DTOs.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{UserRole, UserStatus};

/// Empty `{}` data payload used for actions with no response object.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct EmptyData {}

/// Response body returned by `GET /api/v1/auth/csrf`.
#[derive(Debug, Clone, Serialize)]
pub struct CsrfTokenResponse {
    #[serde(rename = "csrfToken")]
    pub csrf_token: String,
}

/// Account registration payload (`POST /api/v1/auth/register`).
#[derive(Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
}

impl fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Created user account summary returned by `POST /api/v1/auth/register`.
#[derive(Debug, Clone, Serialize)]
pub struct RegisterResponse {
    pub id: Uuid,
    pub email: String,
    pub role: UserRole,
}

/// Account login payload (`POST /api/v1/auth/login`).
#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated user summary embedded inside `POST /api/v1/auth/login`.
#[derive(Debug, Clone, Serialize)]
pub struct LoginUserDto {
    pub id: Uuid,
    pub email: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub has_vault: bool,
}

/// Login response payload (`POST /api/v1/auth/login`).
#[derive(Debug, Clone, Serialize)]
pub struct LoginResponse {
    pub user: LoginUserDto,
}

/// Authenticated current-user profile returned by `GET /api/v1/auth/me`.
#[derive(Debug, Clone, Serialize)]
pub struct MeResponse {
    pub id: Uuid,
    pub email: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub has_vault: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Sanitized session item returned by `GET /api/v1/auth/sessions` (never contains `token_id` or JWT).
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummaryDto {
    pub id: Uuid,
    pub is_current: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

/// Active/recent session list payload returned by `GET /api/v1/auth/sessions`.
#[derive(Debug, Clone, Serialize)]
pub struct SessionListResponse {
    pub sessions: Vec<SessionSummaryDto>,
}

/// Outcome returned by `DELETE /api/v1/auth/sessions/:id`.
#[derive(Debug, Clone, Serialize)]
pub struct RevokeSessionResponse {
    pub id: Uuid,
    pub is_current: bool,
}

/// Account Password update request (`POST /api/v1/auth/change-password`).
#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

impl fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangePasswordRequest")
            .field("current_password", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .finish()
    }
}

/// Administrator request body for `PATCH /api/v1/admin/users/:id/status`.
#[derive(Debug, Deserialize)]
pub struct UpdateUserStatusRequest {
    pub status: UserStatus,
}

/// Administrator response body for `PATCH /api/v1/admin/users/:id/status`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminUserStatusResponse {
    pub id: Uuid,
    pub email: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub revoked_sessions: u64,
}
