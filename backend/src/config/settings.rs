//! Typed configuration loading and fail-closed startup validation.

use std::env;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use thiserror::Error;
use url::Url;

pub const DEFAULT_REQUEST_BODY_LIMIT_BYTES: usize = 64 * 1024;
pub const MIN_REQUEST_BODY_LIMIT_BYTES: usize = 1024;
pub const MAX_REQUEST_BODY_LIMIT_BYTES: usize = 10 * 1024 * 1024;

pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
pub const MIN_REQUEST_TIMEOUT_SECS: u64 = 1;
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 120;

pub const DEFAULT_SESSION_TTL_SECONDS: u64 = 3600;
pub const MIN_SESSION_TTL_SECONDS: u64 = 60;
pub const MAX_SESSION_TTL_SECONDS: u64 = 86_400;
pub const MIN_SIGNING_SECRET_LEN: usize = 32;
pub const MIN_ACCOUNT_PASSWORD_LEN: usize = 12;
pub const MAX_ACCOUNT_PASSWORD_LEN: usize = 128;

/// Runtime environment mode controlling security invariants such as cookie `Secure` gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Development,
    Production,
}

impl AppEnv {
    /// Whether verbose development diagnostics are active.
    #[must_use]
    pub const fn is_development(self) -> bool {
        matches!(self, Self::Development)
    }
}

impl fmt::Display for AppEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Development => f.write_str("development"),
            Self::Production => f.write_str("production"),
        }
    }
}

/// Configuration validation failures raised before starting the HTTP server.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("missing required environment variable `{0}`")]
    MissingVar(&'static str),

    #[error("environment variable `{name}` has invalid value: {reason}")]
    InvalidValue { name: &'static str, reason: String },

    #[error(
        "insecure configuration rejected: COOKIE_SECURE=false is only permitted when APP_ENV=development"
    )]
    InsecureCookieConfig,
}

/// Validated runtime settings for the backend server, database pool, and authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct Settings {
    pub app_env: AppEnv,
    pub host: IpAddr,
    pub port: u16,
    pub allowed_origin: String,
    pub cookie_secure: bool,
    pub rust_log: String,
    pub request_body_limit_bytes: usize,
    pub request_timeout_secs: u64,
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_issuer: String,
    pub jwt_audience: String,
    pub session_ttl_seconds: u64,
    pub csrf_hmac_secret: String,
}

/// Validated seed configuration read exclusively by `src/bin/seed_admin.rs`.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminSeedSettings {
    pub email: String,
    pub password: String,
}

impl fmt::Debug for AdminSeedSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminSeedSettings")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("app_env", &self.app_env)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("allowed_origin", &self.allowed_origin)
            .field("cookie_secure", &self.cookie_secure)
            .field("rust_log", &self.rust_log)
            .field("request_body_limit_bytes", &self.request_body_limit_bytes)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("database_url", &"[REDACTED]")
            .field("jwt_secret", &"[REDACTED]")
            .field("jwt_issuer", &self.jwt_issuer)
            .field("jwt_audience", &self.jwt_audience)
            .field("session_ttl_seconds", &self.session_ttl_seconds)
            .field("csrf_hmac_secret", &"[REDACTED]")
            .finish()
    }
}

impl Settings {
    /// Load configuration from `.env` (if present) and process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();
        Self::from_lookup(|key| env::var(key).ok())
    }

    /// Parse and validate configuration from a deterministic lookup function.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let app_env = parse_app_env(&require_non_empty(&lookup, "APP_ENV")?)?;
        let host = parse_host(&require_non_empty(&lookup, "BACKEND_HOST")?)?;
        let port = parse_port(&require_non_empty(&lookup, "BACKEND_PORT")?)?;
        let allowed_origin = validate_origin(&require_non_empty(&lookup, "ALLOWED_ORIGIN")?)?;

        let cookie_secure = parse_bool(
            "COOKIE_SECURE",
            &require_non_empty(&lookup, "COOKIE_SECURE")?,
        )?;
        if !cookie_secure && !app_env.is_development() {
            return Err(ConfigError::InsecureCookieConfig);
        }

        let rust_log = match lookup("RUST_LOG") {
            Some(val) if !val.trim().is_empty() => val.trim().to_owned(),
            _ if app_env.is_development() => "securevault_backend=debug,tower_http=info".to_owned(),
            _ => "securevault_backend=info,tower_http=warn".to_owned(),
        };

        let request_body_limit_bytes = parse_optional_usize(
            &lookup,
            "REQUEST_BODY_LIMIT_BYTES",
            DEFAULT_REQUEST_BODY_LIMIT_BYTES,
            MIN_REQUEST_BODY_LIMIT_BYTES,
            MAX_REQUEST_BODY_LIMIT_BYTES,
        )?;

        let request_timeout_secs = parse_optional_u64(
            &lookup,
            "REQUEST_TIMEOUT_SECS",
            DEFAULT_REQUEST_TIMEOUT_SECS,
            MIN_REQUEST_TIMEOUT_SECS,
            MAX_REQUEST_TIMEOUT_SECS,
        )?;

        let database_url = validate_database_url(&require_non_empty(&lookup, "DATABASE_URL")?)?;

        let jwt_secret =
            validate_signing_secret("JWT_SECRET", &require_non_empty(&lookup, "JWT_SECRET")?)?;
        let jwt_issuer =
            validate_claim_value("JWT_ISSUER", &require_non_empty(&lookup, "JWT_ISSUER")?)?;
        let jwt_audience =
            validate_claim_value("JWT_AUDIENCE", &require_non_empty(&lookup, "JWT_AUDIENCE")?)?;
        let session_ttl_seconds = parse_optional_u64(
            &lookup,
            "SESSION_TTL_SECONDS",
            DEFAULT_SESSION_TTL_SECONDS,
            MIN_SESSION_TTL_SECONDS,
            MAX_SESSION_TTL_SECONDS,
        )?;
        let csrf_hmac_secret = validate_signing_secret(
            "CSRF_HMAC_SECRET",
            &require_non_empty(&lookup, "CSRF_HMAC_SECRET")?,
        )?;
        if csrf_hmac_secret == jwt_secret {
            return Err(ConfigError::InvalidValue {
                name: "CSRF_HMAC_SECRET",
                reason: "must differ from JWT_SECRET to isolate signing domains".to_owned(),
            });
        }

        Ok(Self {
            app_env,
            host,
            port,
            allowed_origin,
            cookie_secure,
            rust_log,
            request_body_limit_bytes,
            request_timeout_secs,
            database_url,
            jwt_secret,
            jwt_issuer,
            jwt_audience,
            session_ttl_seconds,
            csrf_hmac_secret,
        })
    }

    /// Return the combined socket address for binding the HTTP listener.
    #[must_use]
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}

/// Load and validate only `DATABASE_URL` from `.env` or environment variables.
pub fn database_url_from_env() -> Result<String, ConfigError> {
    let _ = dotenvy::dotenv();
    let raw = require_non_empty(&|key| env::var(key).ok(), "DATABASE_URL")?;
    validate_database_url(&raw)
}

impl AdminSeedSettings {
    /// Load and validate `ADMIN_SEED_EMAIL` and `ADMIN_SEED_PASSWORD` for the CLI seeder.
    pub fn from_env() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();
        Self::from_lookup(|key| env::var(key).ok())
    }

    /// Parse and validate seed credentials from a deterministic lookup function.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_email = require_non_empty(&lookup, "ADMIN_SEED_EMAIL")?;
        let email =
            crate::utils::validation::normalize_and_validate_email(&raw_email).map_err(|_| {
                ConfigError::InvalidValue {
                    name: "ADMIN_SEED_EMAIL",
                    reason: "must be a valid email address between 3 and 254 characters".to_owned(),
                }
            })?;

        let password = lookup("ADMIN_SEED_PASSWORD")
            .filter(|v| !v.is_empty())
            .ok_or(ConfigError::MissingVar("ADMIN_SEED_PASSWORD"))?;
        if password.contains("REPLACE_WITH_") {
            return Err(ConfigError::InvalidValue {
                name: "ADMIN_SEED_PASSWORD",
                reason: "placeholder secret must be replaced".to_owned(),
            });
        }
        if crate::utils::validation::validate_account_password(&password).is_err() {
            return Err(ConfigError::InvalidValue {
                name: "ADMIN_SEED_PASSWORD",
                reason: format!(
                    "must be between {MIN_ACCOUNT_PASSWORD_LEN} and {MAX_ACCOUNT_PASSWORD_LEN} non-whitespace characters"
                ),
            });
        }

        Ok(Self { email, password })
    }
}

fn require_non_empty<F>(lookup: &F, name: &'static str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(name) {
        Some(value) if !value.trim().is_empty() => Ok(value.trim().to_owned()),
        _ => Err(ConfigError::MissingVar(name)),
    }
}

fn parse_app_env(raw: &str) -> Result<AppEnv, ConfigError> {
    match raw {
        "development" => Ok(AppEnv::Development),
        "production" => Ok(AppEnv::Production),
        _ => Err(ConfigError::InvalidValue {
            name: "APP_ENV",
            reason: "expected `development` or `production`".to_owned(),
        }),
    }
}

fn parse_host(raw: &str) -> Result<IpAddr, ConfigError> {
    raw.parse().map_err(|_| ConfigError::InvalidValue {
        name: "BACKEND_HOST",
        reason: "must be a valid IPv4 or IPv6 address".to_owned(),
    })
}

fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let port: u16 = raw.parse().map_err(|_| ConfigError::InvalidValue {
        name: "BACKEND_PORT",
        reason: "must be an integer between 1 and 65535".to_owned(),
    })?;
    if port == 0 {
        return Err(ConfigError::InvalidValue {
            name: "BACKEND_PORT",
            reason: "port 0 is not permitted".to_owned(),
        });
    }
    Ok(port)
}

fn parse_bool(name: &'static str, raw: &str) -> Result<bool, ConfigError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::InvalidValue {
            name,
            reason: "expected `true` or `false`".to_owned(),
        }),
    }
}

fn parse_optional_usize<F>(
    lookup: &F,
    name: &'static str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(name) {
        None => Ok(default),
        Some(raw) if raw.trim().is_empty() => Ok(default),
        Some(raw) => {
            let parsed: usize = raw.trim().parse().map_err(|_| ConfigError::InvalidValue {
                name,
                reason: format!("must be an integer between {min} and {max}"),
            })?;
            if parsed < min || parsed > max {
                return Err(ConfigError::InvalidValue {
                    name,
                    reason: format!("must be between {min} and {max}"),
                });
            }
            Ok(parsed)
        }
    }
}

fn parse_optional_u64<F>(
    lookup: &F,
    name: &'static str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(name) {
        None => Ok(default),
        Some(raw) if raw.trim().is_empty() => Ok(default),
        Some(raw) => {
            let parsed: u64 = raw.trim().parse().map_err(|_| ConfigError::InvalidValue {
                name,
                reason: format!("must be an integer between {min} and {max}"),
            })?;
            if parsed < min || parsed > max {
                return Err(ConfigError::InvalidValue {
                    name,
                    reason: format!("must be between {min} and {max}"),
                });
            }
            Ok(parsed)
        }
    }
}

fn validate_origin(raw: &str) -> Result<String, ConfigError> {
    if raw == "*" {
        return Err(ConfigError::InvalidValue {
            name: "ALLOWED_ORIGIN",
            reason: "wildcard `*` origins are forbidden".to_owned(),
        });
    }

    let parsed = Url::parse(raw).map_err(|_| ConfigError::InvalidValue {
        name: "ALLOWED_ORIGIN",
        reason: "must be a valid http or https URL origin".to_owned(),
    })?;

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(ConfigError::InvalidValue {
            name: "ALLOWED_ORIGIN",
            reason: "scheme must be `http` or `https`".to_owned(),
        });
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::InvalidValue {
            name: "ALLOWED_ORIGIN",
            reason: "userinfo is not permitted in ALLOWED_ORIGIN".to_owned(),
        });
    }

    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::InvalidValue {
            name: "ALLOWED_ORIGIN",
            reason: "origin must not contain a path, query, or fragment".to_owned(),
        });
    }

    let host = parsed.host_str().ok_or_else(|| ConfigError::InvalidValue {
        name: "ALLOWED_ORIGIN",
        reason: "origin host is required".to_owned(),
    })?;

    let normalized = match parsed.port() {
        Some(port) => format!("{}://{}:{}", parsed.scheme(), host, port),
        None => format!("{}://{}", parsed.scheme(), host),
    };

    Ok(normalized)
}

fn validate_database_url(raw: &str) -> Result<String, ConfigError> {
    let parsed = Url::parse(raw).map_err(|_| ConfigError::InvalidValue {
        name: "DATABASE_URL",
        reason: "must be a valid PostgreSQL connection URL".to_owned(),
    })?;

    if parsed.scheme() != "postgres" && parsed.scheme() != "postgresql" {
        return Err(ConfigError::InvalidValue {
            name: "DATABASE_URL",
            reason: "scheme must be `postgres` or `postgresql`".to_owned(),
        });
    }

    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(ConfigError::InvalidValue {
            name: "DATABASE_URL",
            reason: "database host is required".to_owned(),
        });
    }

    if parsed.username().is_empty() {
        return Err(ConfigError::InvalidValue {
            name: "DATABASE_URL",
            reason: "database username is required".to_owned(),
        });
    }

    let db_name = parsed.path().trim_start_matches('/');
    if db_name.is_empty() {
        return Err(ConfigError::InvalidValue {
            name: "DATABASE_URL",
            reason: "database name path segment is required".to_owned(),
        });
    }

    Ok(raw.to_owned())
}

fn validate_signing_secret(name: &'static str, raw: &str) -> Result<String, ConfigError> {
    if raw.contains("REPLACE_WITH_") {
        return Err(ConfigError::InvalidValue {
            name,
            reason: "placeholder secret must be replaced with CSPRNG entropy".to_owned(),
        });
    }

    if raw.len() < MIN_SIGNING_SECRET_LEN {
        return Err(ConfigError::InvalidValue {
            name,
            reason: format!("must be at least {MIN_SIGNING_SECRET_LEN} characters"),
        });
    }

    Ok(raw.to_owned())
}

fn validate_claim_value(name: &'static str, raw: &str) -> Result<String, ConfigError> {
    if raw.len() > 128 {
        return Err(ConfigError::InvalidValue {
            name,
            reason: "must be at most 128 characters".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn valid_dev_map() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("APP_ENV", "development"),
            ("BACKEND_HOST", "127.0.0.1"),
            ("BACKEND_PORT", "3000"),
            ("ALLOWED_ORIGIN", "http://localhost:5173"),
            ("COOKIE_SECURE", "false"),
            ("RUST_LOG", "securevault_backend=debug"),
            (
                "DATABASE_URL",
                concat!(
                    "postgres://securevault_app",
                    ":",
                    "dev_test_fixture",
                    "@localhost:5432/securevault_db"
                ),
            ),
            (
                "JWT_SECRET",
                "dev_jwt_secret_value_with_plenty_of_entropy_0123456789abcdef",
            ),
            ("JWT_ISSUER", "securevault"),
            ("JWT_AUDIENCE", "securevault-web"),
            ("SESSION_TTL_SECONDS", "3600"),
            (
                "CSRF_HMAC_SECRET",
                "dev_csrf_secret_value_distinct_from_jwt_secret_fedcba987654",
            ),
        ])
    }

    #[test]
    fn loads_valid_development_settings_and_redacts_database_url_in_debug() {
        let map = valid_dev_map();
        let cfg = Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned()))
            .expect("valid development settings should load");

        assert_eq!(cfg.app_env, AppEnv::Development);
        assert_eq!(cfg.port, 3000);
        assert_eq!(cfg.allowed_origin, "http://localhost:5173");
        assert!(!cfg.cookie_secure);
        assert_eq!(
            cfg.request_body_limit_bytes,
            DEFAULT_REQUEST_BODY_LIMIT_BYTES
        );
        assert_eq!(cfg.request_timeout_secs, DEFAULT_REQUEST_TIMEOUT_SECS);

        let debug_str = format!("{cfg:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("localdevpass"));
        assert!(!debug_str.contains("dev_jwt_secret"));
        assert!(!debug_str.contains("dev_csrf_secret"));
    }

    #[test]
    fn loads_valid_production_settings_and_custom_limits() {
        let mut map = valid_dev_map();
        map.insert("APP_ENV", "production");
        map.insert("COOKIE_SECURE", "true");
        map.insert("REQUEST_BODY_LIMIT_BYTES", "131072");
        map.insert("REQUEST_TIMEOUT_SECS", "15");
        map.remove("RUST_LOG");

        let cfg = Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned()))
            .expect("valid production settings should load");

        assert_eq!(cfg.app_env, AppEnv::Production);
        assert!(cfg.cookie_secure);
        assert_eq!(cfg.request_body_limit_bytes, 131_072);
        assert_eq!(cfg.request_timeout_secs, 15);
        assert_eq!(cfg.rust_log, "securevault_backend=info,tower_http=warn");
    }

    #[test]
    fn fails_when_mandatory_var_is_missing() {
        let mut map = valid_dev_map();
        map.remove("DATABASE_URL");

        let err = Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned()))
            .expect_err("missing DATABASE_URL must fail");

        assert_eq!(err, ConfigError::MissingVar("DATABASE_URL"));
    }

    #[test]
    fn rejects_invalid_or_non_postgres_database_url() {
        let mut map = valid_dev_map();
        map.insert("DATABASE_URL", "mysql://root:pass@localhost:3306/app");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "DATABASE_URL",
                ..
            })
        ));

        map.insert("DATABASE_URL", "postgres://localhost:5432/securevault_db");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "DATABASE_URL",
                ..
            })
        ));
    }

    #[test]
    fn fails_on_invalid_port_or_environment() {
        let mut map = valid_dev_map();
        map.insert("BACKEND_PORT", "0");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "BACKEND_PORT",
                ..
            })
        ));

        map.insert("BACKEND_PORT", "3000");
        map.insert("APP_ENV", "staging");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "APP_ENV",
                ..
            })
        ));
    }

    #[test]
    fn fails_on_invalid_body_limit_or_timeout() {
        let mut map = valid_dev_map();
        map.insert("REQUEST_BODY_LIMIT_BYTES", "100");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "REQUEST_BODY_LIMIT_BYTES",
                ..
            })
        ));

        map.insert("REQUEST_BODY_LIMIT_BYTES", "65536");
        map.insert("REQUEST_TIMEOUT_SECS", "0");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "REQUEST_TIMEOUT_SECS",
                ..
            })
        ));
    }

    #[test]
    fn fails_closed_when_cookie_secure_false_in_production() {
        let mut map = valid_dev_map();
        map.insert("APP_ENV", "production");
        map.insert("COOKIE_SECURE", "false");

        let err = Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned()))
            .expect_err("insecure cookie under production must fail closed");

        assert_eq!(err, ConfigError::InsecureCookieConfig);
    }

    #[test]
    fn rejects_wildcard_or_path_origin() {
        let mut map = valid_dev_map();
        map.insert("ALLOWED_ORIGIN", "*");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "ALLOWED_ORIGIN",
                ..
            })
        ));

        map.insert("ALLOWED_ORIGIN", "http://localhost:5173/app");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "ALLOWED_ORIGIN",
                ..
            })
        ));
    }

    #[test]
    fn rejects_weak_placeholder_or_reused_signing_secrets_and_bad_ttl() {
        let mut map = valid_dev_map();
        map.insert("JWT_SECRET", "short_secret");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "JWT_SECRET",
                ..
            })
        ));

        map.insert(
            "JWT_SECRET",
            "REPLACE_WITH_AT_LEAST_64_HEX_CHARS_OF_CSPRNG_ENTROPY",
        );
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "JWT_SECRET",
                ..
            })
        ));

        let same_secret = "identical_secret_value_for_both_jwt_and_csrf_should_fail";
        map.insert("JWT_SECRET", same_secret);
        map.insert("CSRF_HMAC_SECRET", same_secret);
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "CSRF_HMAC_SECRET",
                ..
            })
        ));

        let mut map = valid_dev_map();
        map.insert("SESSION_TTL_SECONDS", "30");
        assert!(matches!(
            Settings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "SESSION_TTL_SECONDS",
                ..
            })
        ));
    }

    #[test]
    fn validates_and_redacts_admin_seed_settings() {
        let map = HashMap::from([
            ("ADMIN_SEED_EMAIL", "  Admin@SecureVault.Local "),
            ("ADMIN_SEED_PASSWORD", "AdminStrongPassword123!"),
        ]);
        let seed = AdminSeedSettings::from_lookup(|k| map.get(k).map(|v| (*v).to_owned()))
            .expect("valid seed settings load");
        assert_eq!(seed.email, "admin@securevault.local");
        assert!(!format!("{seed:?}").contains("AdminStrongPassword123!"));

        let weak = HashMap::from([
            ("ADMIN_SEED_EMAIL", "admin@securevault.local"),
            ("ADMIN_SEED_PASSWORD", "too_short"),
        ]);
        assert!(matches!(
            AdminSeedSettings::from_lookup(|k| weak.get(k).map(|v| (*v).to_owned())),
            Err(ConfigError::InvalidValue {
                name: "ADMIN_SEED_PASSWORD",
                ..
            })
        ));
    }
}
