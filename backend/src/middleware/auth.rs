//! Request authentication and role-based authorization extractors.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::cookie::CookieJar;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::{UserRole, UserStatus};
use crate::repositories::sessions::{VerifiedSessionRecord, find_verified_session};
use crate::services::csrf::CSRF_ANON_SUBJECT;
use crate::services::jwt::SESSION_COOKIE_NAME;
use crate::state::AppState;

/// Server-verified authenticated principal extracted from `sv_session` + PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
    pub email: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub created_at: OffsetDateTime,
    pub jti: Uuid,
    pub has_vault: bool,
}

impl From<VerifiedSessionRecord> for AuthenticatedUser {
    fn from(record: VerifiedSessionRecord) -> Self {
        Self {
            user_id: record.user_id,
            email: record.email,
            role: record.role,
            status: record.status,
            created_at: record.created_at,
            jti: record.token_id,
            has_vault: record.has_vault,
        }
    }
}

/// Verify an optional `sv_session` cookie against JWT signature/claims and active PostgreSQL state.
pub async fn verify_session_from_jar(
    state: &AppState,
    jar: &CookieJar,
) -> Result<Option<AuthenticatedUser>, AppError> {
    let Some(token) = jar.get(SESSION_COOKIE_NAME).map(|cookie| cookie.value()) else {
        return Ok(None);
    };

    let Ok(claims) = state.jwt().verify_token(token) else {
        return Ok(None);
    };

    let Some(record) = find_verified_session(state.db(), claims.sub, claims.jti).await? else {
        return Ok(None);
    };

    let now = OffsetDateTime::now_utc();
    if record.revoked_at.is_some()
        || record.expires_at <= now
        || record.status != UserStatus::Active
    {
        return Ok(None);
    }

    Ok(Some(AuthenticatedUser::from(record)))
}

/// Resolve the CSRF HMAC binding subject (`jti` if an active session exists, else `"anon"`).
pub async fn resolve_csrf_subject(state: &AppState, jar: &CookieJar) -> Result<String, AppError> {
    Ok(verify_session_from_jar(state, jar)
        .await?
        .map_or_else(|| CSRF_ANON_SUBJECT.to_owned(), |user| user.jti.to_string()))
}

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_request_parts(parts, state)
            .await
            .map_err(|_| AppError::Unauthorized)?;

        verify_session_from_jar(state, &jar)
            .await?
            .ok_or(AppError::Unauthorized)
    }
}

/// Authorization guard restricting access strictly to `role = user` (rejects `admin` with `403`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequireRegularUser(pub AuthenticatedUser);

impl FromRequestParts<AppState> for RequireRegularUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user = AuthenticatedUser::from_request_parts(parts, state).await?;
        if user.role != UserRole::User {
            return Err(AppError::Forbidden(
                "Administrators are not permitted to access personal vault operations".to_owned(),
            ));
        }
        Ok(Self(user))
    }
}

/// Authorization guard restricting access strictly to `role = admin` (rejects `user` with `403`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequireAdmin(pub AuthenticatedUser);

impl FromRequestParts<AppState> for RequireAdmin {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user = AuthenticatedUser::from_request_parts(parts, state).await?;
        if user.role != UserRole::Admin {
            return Err(AppError::Forbidden(
                "Administrator privileges required".to_owned(),
            ));
        }
        Ok(Self(user))
    }
}
