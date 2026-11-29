//! Repository infrastructure: centralized SQLx error mapping, transaction helpers,
//! and domain repositories (`users`, `sessions`, `vaults`, `vault_items`, `audit_logs`).

pub mod admin;
pub mod audit_logs;
pub mod sessions;
pub mod users;
pub mod vault_items;
pub mod vaults;

use sqlx::{PgPool, Postgres, Transaction};

use crate::errors::AppError;

/// Start a PostgreSQL transaction on the application pool.
pub async fn begin_tx(pool: &PgPool) -> Result<Transaction<'_, Postgres>, AppError> {
    pool.begin().await.map_err(map_sqlx_error)
}

/// Convert low-level `sqlx::Error` values into sanitized [`AppError`] variants.
///
/// Maps constraint violations cleanly (`23505` -> `Conflict`, `23503`/`23514` -> `Validation`)
/// without ever leaking SQL statements, table internals, or connection strings to clients.
#[must_use]
pub fn map_sqlx_error(err: sqlx::Error) -> AppError {
    match &err {
        sqlx::Error::RowNotFound => AppError::NotFound,
        sqlx::Error::Database(db_err) => match db_err.code().as_deref() {
            Some("23505") => AppError::Conflict("Resource already exists".to_owned()),
            Some("23503") | Some("23514") | Some("22P02") => {
                AppError::Validation("Database constraint rejected input".to_owned())
            }
            _ => AppError::Internal(format!("database query error: {err}")),
        },
        sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed => {
            AppError::ServiceUnavailable("database pool unavailable".to_owned())
        }
        _ => AppError::Internal(format!("database execution error: {err}")),
    }
}
