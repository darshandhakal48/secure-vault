use std::net::SocketAddr;
use std::process::ExitCode;

use securevault_backend::app::build_router;
use securevault_backend::config::Settings;
use securevault_backend::database::health::check_readiness;
use securevault_backend::database::pool::{connect_pool, run_migrations};
use securevault_backend::state::AppState;
use tokio::net::TcpListener;
use tokio::signal;
use tracing::{error, info};
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::main]
async fn main() -> ExitCode {
    let settings = match Settings::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    init_tracing(&settings.rust_log);

    let pool = match connect_pool(&settings.database_url).await {
        Ok(pool) => pool,
        Err(err) => {
            error!(error = %err, "Failed to establish PostgreSQL connection pool");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = check_readiness(&pool).await {
        error!(error = %err, "Initial PostgreSQL connectivity check failed");
        pool.close().await;
        return ExitCode::FAILURE;
    }

    if let Err(err) = run_migrations(&pool).await {
        error!(error = %err, "Failed to execute PostgreSQL migrations");
        pool.close().await;
        return ExitCode::FAILURE;
    }
    info!("PostgreSQL connection pool ready and migrations verified");

    let bind_addr = settings.socket_addr();
    let app_env = settings.app_env;
    let body_limit = settings.request_body_limit_bytes;
    let timeout_secs = settings.request_timeout_secs;

    let state = match AppState::try_new(settings, pool.clone()) {
        Ok(state) => state,
        Err(err) => {
            error!(error = %err, "Failed to initialize application state");
            pool.close().await;
            return ExitCode::FAILURE;
        }
    };
    let router = match build_router(state) {
        Ok(router) => router,
        Err(err) => {
            error!(error = %err, "Failed to construct HTTP router");
            pool.close().await;
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(bind_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            error!(addr = %bind_addr, error = %err, "Failed to bind TCP listener");
            pool.close().await;
            return ExitCode::FAILURE;
        }
    };

    info!(
        addr = %bind_addr,
        env = %app_env,
        body_limit_bytes = body_limit,
        timeout_secs = timeout_secs,
        "SecureVault backend listening"
    );

    let serve_result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    pool.close().await;

    if let Err(err) = serve_result {
        error!(error = %err, "HTTP server terminated with error");
        return ExitCode::FAILURE;
    }

    info!("SecureVault backend shutdown complete");
    ExitCode::SUCCESS
}

fn init_tracing(directive: &str) {
    let filter = EnvFilter::try_new(directive).unwrap_or_else(|_| EnvFilter::new("info"));
    fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .init();
}

async fn shutdown_signal() {
    if let Err(err) = signal::ctrl_c().await {
        error!(error = %err, "Failed to install Ctrl+C shutdown handler");
        return;
    }

    info!("Shutdown signal received; draining in-flight requests");
}
