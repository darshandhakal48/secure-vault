//! Standalone idempotent CLI binary to seed or refresh the Administrator account.
//!
//! Usage: `cargo run --bin seed_admin`

use std::process::ExitCode;

use securevault_backend::config::AdminSeedSettings;
use securevault_backend::config::settings::database_url_from_env;
use securevault_backend::database::health::check_readiness;
use securevault_backend::database::pool::{connect_pool, run_migrations};
use securevault_backend::services::auth::seed_admin_account;
use securevault_backend::services::password::PasswordService;
use tracing::{error, info};
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let database_url = match database_url_from_env() {
        Ok(url) => url,
        Err(err) => {
            error!(error = %err, "Database configuration validation failed");
            return ExitCode::FAILURE;
        }
    };

    let seed_settings = match AdminSeedSettings::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "Administrator seed configuration validation failed");
            return ExitCode::FAILURE;
        }
    };

    let password_service = match PasswordService::try_new() {
        Ok(svc) => svc,
        Err(err) => {
            error!(error = %err, "Failed to initialize password hashing service");
            return ExitCode::FAILURE;
        }
    };

    let pool = match connect_pool(&database_url).await {
        Ok(pool) => pool,
        Err(err) => {
            error!(error = %err, "Failed to connect to PostgreSQL");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = check_readiness(&pool).await {
        error!(error = %err, "PostgreSQL readiness check failed");
        pool.close().await;
        return ExitCode::FAILURE;
    }

    if let Err(err) = run_migrations(&pool).await {
        error!(error = %err, "Failed to apply PostgreSQL migrations");
        pool.close().await;
        return ExitCode::FAILURE;
    }

    let exit = match seed_admin_account(&pool, &password_service, &seed_settings).await {
        Ok(admin) => {
            info!(
                user_id = %admin.id,
                email = %admin.email,
                role = %admin.role,
                status = %admin.status,
                "Administrator account seeded successfully"
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "Failed to seed administrator account");
            ExitCode::FAILURE
        }
    };

    pool.close().await;
    exit
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .init();
}
