//! Bounded PostgreSQL `PgPool` construction and SQLx migration execution.

use std::str::FromStr;
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

use crate::errors::AppError;

pub const POOL_MAX_CONNECTIONS: u32 = 10;
pub const POOL_MIN_CONNECTIONS: u32 = 0;
pub const POOL_ACQUIRE_TIMEOUT_SECS: u64 = 5;
pub const POOL_IDLE_TIMEOUT_SECS: u64 = 300;
pub const POOL_MAX_LIFETIME_SECS: u64 = 1800;

fn parse_connect_options(database_url: &str) -> Result<PgConnectOptions, AppError> {
    let mut options = PgConnectOptions::from_str(database_url).map_err(|_| {
        AppError::Configuration("invalid PostgreSQL DATABASE_URL format".to_owned())
    })?;
    // Docker Desktop binds `127.0.0.1:5432` (IPv4 only), while Windows resolves `localhost`
    // to `[::1]` first and stalls past our 5s acquire_timeout waiting on IPv6 SYN timeouts.
    if options.get_host().eq_ignore_ascii_case("localhost") {
        options = options.host("127.0.0.1");
    }
    Ok(options.ssl_mode(PgSslMode::Disable))
}

fn configured_pool_options(acquire_timeout_secs: u64) -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(POOL_MAX_CONNECTIONS)
        .min_connections(POOL_MIN_CONNECTIONS)
        .acquire_timeout(Duration::from_secs(acquire_timeout_secs))
        .idle_timeout(Some(Duration::from_secs(POOL_IDLE_TIMEOUT_SECS)))
        .max_lifetime(Some(Duration::from_secs(POOL_MAX_LIFETIME_SECS)))
}

/// Establish a bounded PostgreSQL connection pool and verify initial connectivity.
pub async fn connect_pool(database_url: &str) -> Result<PgPool, AppError> {
    let options = parse_connect_options(database_url)?;
    configured_pool_options(POOL_ACQUIRE_TIMEOUT_SECS)
        .connect_with(options)
        .await
        .map_err(|err| AppError::Internal(format!("failed to connect to PostgreSQL: {err}")))
}

/// Construct a lazy PostgreSQL pool with bounded settings (opens connections only on query).
///
/// Useful for isolated router unit tests and unreachable-database readiness checks.
pub fn connect_lazy_pool(
    database_url: &str,
    acquire_timeout_secs: u64,
) -> Result<PgPool, AppError> {
    let options = parse_connect_options(database_url)?;
    Ok(configured_pool_options(acquire_timeout_secs).connect_lazy_with(options))
}

/// Execute version-controlled SQLx migrations against the configured pool.
///
/// Fails startup immediately if any migration cannot be applied cleanly.
pub async fn run_migrations(pool: &PgPool) -> Result<(), AppError> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|err| AppError::Internal(format!("database migration failed: {err}")))
}
