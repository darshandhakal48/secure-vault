//! Shared immutable application state passed across Axum handlers and middleware.

use std::sync::Arc;

use sqlx::PgPool;

use crate::config::Settings;
use crate::errors::AppError;
use crate::middleware::rate_limit::{RateLimitSettings, RateLimiters};
use crate::services::csrf::CsrfService;
use crate::services::jwt::JwtService;
use crate::services::password::PasswordService;

/// Non-sensitive application metadata included in health responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppMetadata {
    pub service_name: &'static str,
    pub api_version: &'static str,
}

impl Default for AppMetadata {
    fn default() -> Self {
        Self {
            service_name: "securevault-backend",
            api_version: "v1",
        }
    }
}

/// Shared runtime state container for Axum handlers and security middleware.
#[derive(Debug, Clone)]
pub struct AppState {
    settings: Arc<Settings>,
    metadata: AppMetadata,
    db: PgPool,
    password: PasswordService,
    jwt: JwtService,
    csrf: CsrfService,
    rate_limiters: RateLimiters,
}

impl AppState {
    /// Construct application state from validated startup settings and an active `PgPool`.
    pub fn try_new(settings: Settings, db: PgPool) -> Result<Self, AppError> {
        Self::try_new_with_rate_limits(settings, db, RateLimitSettings::default())
    }

    /// Construct application state with explicit route-tier rate-limit quotas (e.g., deterministic security tests).
    pub fn try_new_with_rate_limits(
        settings: Settings,
        db: PgPool,
        rate_limits: RateLimitSettings,
    ) -> Result<Self, AppError> {
        let password = PasswordService::try_new()?;
        let jwt = JwtService::try_new(
            &settings.jwt_secret,
            &settings.jwt_issuer,
            &settings.jwt_audience,
            settings.session_ttl_seconds,
        )?;
        let csrf = CsrfService::new(&settings.csrf_hmac_secret);
        let rate_limiters = RateLimiters::try_new(rate_limits, settings.app_env.is_development())?;

        Ok(Self {
            settings: Arc::new(settings),
            metadata: AppMetadata::default(),
            db,
            password,
            jwt,
            csrf,
            rate_limiters,
        })
    }

    /// Access validated runtime configuration.
    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Access immutable service metadata.
    #[must_use]
    pub const fn metadata(&self) -> AppMetadata {
        self.metadata
    }

    /// Access the bounded PostgreSQL connection pool.
    #[must_use]
    pub fn db(&self) -> &PgPool {
        &self.db
    }

    /// Access the bounded Argon2id password hashing and verification service.
    #[must_use]
    pub fn password(&self) -> &PasswordService {
        &self.password
    }

    /// Access the HS256 session JWT signer and validator.
    #[must_use]
    pub fn jwt(&self) -> &JwtService {
        &self.jwt
    }

    /// Access the HMAC-SHA256 CSRF token service.
    #[must_use]
    pub fn csrf(&self) -> &CsrfService {
        &self.csrf
    }

    /// Access the route-tier `tower_governor` rate limiters.
    #[must_use]
    pub fn rate_limiters(&self) -> &RateLimiters {
        &self.rate_limiters
    }
}
