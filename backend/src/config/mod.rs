//! Centralized application configuration module.

pub mod settings;

pub use settings::{
    AdminSeedSettings, AppEnv, ConfigError, MAX_ACCOUNT_PASSWORD_LEN, MIN_ACCOUNT_PASSWORD_LEN,
    Settings,
};

/// Compatibility alias retained for Phase 01 callers.
pub type AppConfig = Settings;
