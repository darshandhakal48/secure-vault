//! Lightweight PostgreSQL readiness check for `/api/v1/health`.

use std::time::Duration;

use sqlx::PgPool;
use tracing::error;

use crate::errors::AppError;

const READINESS_QUERY_TIMEOUT_SECS: u64 = 2;

/// Execute a minimal `SELECT 1` probe against the PostgreSQL pool with a bounded timeout.
pub async fn check_readiness(pool: &PgPool) -> Result<(), AppError> {
    let query_future = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(pool);

    match tokio::time::timeout(
        Duration::from_secs(READINESS_QUERY_TIMEOUT_SECS),
        query_future,
    )
    .await
    {
        Ok(Ok(1)) => Ok(()),
        Ok(Ok(_)) => Err(AppError::ServiceUnavailable(
            "unexpected PostgreSQL readiness result".to_owned(),
        )),
        Ok(Err(err)) => {
            error!(detail = %err, "PostgreSQL readiness query failed");
            Err(AppError::ServiceUnavailable(
                "database query failed".to_owned(),
            ))
        }
        Err(_) => {
            error!("PostgreSQL readiness query timed out");
            Err(AppError::ServiceUnavailable(
                "database readiness check timed out".to_owned(),
            ))
        }
    }
}
