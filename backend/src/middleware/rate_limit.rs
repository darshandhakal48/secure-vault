//! Route-tier IP rate limiting backed by `tower_governor` and PostgreSQL audit logging.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use governor::middleware::StateInformationMiddleware;
use http::{HeaderValue, Method, Request, StatusCode};
use serde_json::json;
use tower::{Layer, ServiceExt};
use tower_governor::GovernorError;
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_governor::key_extractor::KeyExtractor;

use crate::errors::AppError;
use crate::repositories::audit_logs::{event_type, record_server_event_best_effort};
use crate::state::AppState;

const MAX_AUDIT_PATH_LEN: usize = 128;

/// Endpoint sensitivity tiers enforced across `/api/v1` (root `/health` remains unthrottled).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitTier {
    AuthLogin,
    AuthRegister,
    SensitiveMutation,
    GeneralApi,
}

impl RateLimitTier {
    /// Canonical lowercase audit label stored in `audit_logs.metadata.tier`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthLogin => "auth_login",
            Self::AuthRegister => "auth_register",
            Self::SensitiveMutation => "sensitive_mutation",
            Self::GeneralApi => "general_api",
        }
    }
}

/// Token-bucket quota specification for a single rate-limit tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitQuotaSpec {
    pub burst_size: NonZeroU32,
    pub replenish_interval: Duration,
}

impl RateLimitQuotaSpec {
    /// Build a validated non-zero quota specification.
    ///
    /// Returns `None` if `burst_size == 0` or `replenish_interval` is zero.
    #[must_use]
    pub fn try_new(burst_size: u32, replenish_interval: Duration) -> Option<Self> {
        if replenish_interval.is_zero() {
            return None;
        }
        let burst_size = NonZeroU32::new(burst_size)?;
        Some(Self {
            burst_size,
            replenish_interval,
        })
    }

    fn build_layer(
        self,
        key_extractor: ClientIpKeyExtractor,
        tier: RateLimitTier,
    ) -> Result<GovernorLayer<ClientIpKeyExtractor, StateInformationMiddleware, Body>, AppError>
    {
        let config = GovernorConfigBuilder::default()
            .period(self.replenish_interval)
            .burst_size(self.burst_size.get())
            .key_extractor(key_extractor)
            .use_headers()
            .finish()
            .ok_or_else(|| {
                AppError::Configuration(format!(
                    "invalid rate limit quota for tier {}",
                    tier.as_str()
                ))
            })?;

        Ok(GovernorLayer::new(config)
            .error_handler(move |err| rate_limit_error_response(err, tier)))
    }
}

/// Complete four-tier rate-limit quota profile attached to `AppState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitSettings {
    pub auth_login: RateLimitQuotaSpec,
    pub auth_register: RateLimitQuotaSpec,
    pub sensitive_mutation: RateLimitQuotaSpec,
    pub general_api: RateLimitQuotaSpec,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            auth_login: RateLimitQuotaSpec {
                burst_size: NonZeroU32::new(10).expect("non-zero constant"),
                replenish_interval: Duration::from_secs(6),
            },
            auth_register: RateLimitQuotaSpec {
                burst_size: NonZeroU32::new(8).expect("non-zero constant"),
                replenish_interval: Duration::from_secs(10),
            },
            sensitive_mutation: RateLimitQuotaSpec {
                burst_size: NonZeroU32::new(20).expect("non-zero constant"),
                replenish_interval: Duration::from_secs(2),
            },
            general_api: RateLimitQuotaSpec {
                burst_size: NonZeroU32::new(120).expect("non-zero constant"),
                replenish_interval: Duration::from_millis(500),
            },
        }
    }
}

/// Fail-closed peer IP extractor ignoring spoofable forwarding headers.
///
/// Only falls back to `127.0.0.1` when `ConnectInfo<SocketAddr>` is absent under
/// `APP_ENV=development` (such as Axum `oneshot()` tests). Production servers
/// bind with `into_make_service_with_connect_info::<SocketAddr>()` and reject
/// missing peer identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIpKeyExtractor {
    allow_unconnected_loopback_fallback: bool,
}

impl ClientIpKeyExtractor {
    /// Construct an extractor gated by runtime environment mode.
    #[must_use]
    pub const fn new(allow_unconnected_loopback_fallback: bool) -> Self {
        Self {
            allow_unconnected_loopback_fallback,
        }
    }

    fn resolve_ip<T>(&self, req: &Request<T>) -> Option<IpAddr> {
        if let Some(connect_info) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
            return Some(connect_info.ip());
        }
        if let Some(socket_addr) = req.extensions().get::<SocketAddr>() {
            return Some(socket_addr.ip());
        }
        if self.allow_unconnected_loopback_fallback {
            return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        None
    }
}

impl KeyExtractor for ClientIpKeyExtractor {
    type Key = IpAddr;

    fn extract<T>(&self, req: &Request<T>) -> Result<Self::Key, GovernorError> {
        self.resolve_ip(req)
            .ok_or(GovernorError::UnableToExtractKey)
    }
}

/// Shared tier limiters instantiated once per `AppState` instance.
#[derive(Clone)]
pub struct RateLimiters {
    settings: RateLimitSettings,
    key_extractor: ClientIpKeyExtractor,
    auth_login: GovernorLayer<ClientIpKeyExtractor, StateInformationMiddleware, Body>,
    auth_register: GovernorLayer<ClientIpKeyExtractor, StateInformationMiddleware, Body>,
    sensitive_mutation: GovernorLayer<ClientIpKeyExtractor, StateInformationMiddleware, Body>,
    general_api: GovernorLayer<ClientIpKeyExtractor, StateInformationMiddleware, Body>,
}

impl fmt::Debug for RateLimiters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiters")
            .field("settings", &self.settings)
            .field("key_extractor", &self.key_extractor)
            .finish()
    }
}

impl RateLimiters {
    /// Construct all four route-tier `tower_governor` limiters from validated quota settings.
    pub fn try_new(
        settings: RateLimitSettings,
        allow_unconnected_loopback_fallback: bool,
    ) -> Result<Self, AppError> {
        let key_extractor = ClientIpKeyExtractor::new(allow_unconnected_loopback_fallback);

        Ok(Self {
            settings,
            key_extractor,
            auth_login: settings
                .auth_login
                .build_layer(key_extractor, RateLimitTier::AuthLogin)?,
            auth_register: settings
                .auth_register
                .build_layer(key_extractor, RateLimitTier::AuthRegister)?,
            sensitive_mutation: settings
                .sensitive_mutation
                .build_layer(key_extractor, RateLimitTier::SensitiveMutation)?,
            general_api: settings
                .general_api
                .build_layer(key_extractor, RateLimitTier::GeneralApi)?,
        })
    }

    fn layer_for(
        &self,
        tier: RateLimitTier,
    ) -> &GovernorLayer<ClientIpKeyExtractor, StateInformationMiddleware, Body> {
        match tier {
            RateLimitTier::AuthLogin => &self.auth_login,
            RateLimitTier::AuthRegister => &self.auth_register,
            RateLimitTier::SensitiveMutation => &self.sensitive_mutation,
            RateLimitTier::GeneralApi => &self.general_api,
        }
    }

    fn extract_ip<T>(&self, req: &Request<T>) -> Option<IpAddr> {
        self.key_extractor.resolve_ip(req)
    }
}

#[derive(Debug, Clone, Copy)]
struct RateLimitHit {
    tier: RateLimitTier,
}

fn rate_limit_error_response(error: GovernorError, tier: RateLimitTier) -> Response<Body> {
    match error {
        GovernorError::TooManyRequests { wait_time, headers } => {
            let mut response = AppError::RateLimited.into_response();
            if let Some(rate_headers) = headers {
                for (name, value) in rate_headers {
                    if let Some(header_name) = name {
                        response.headers_mut().insert(header_name, value);
                    }
                }
            }
            clamp_zero_retry_header(&mut response, "retry-after", wait_time);
            clamp_zero_retry_header(&mut response, "x-ratelimit-after", wait_time);
            response.extensions_mut().insert(RateLimitHit { tier });
            response
        }
        GovernorError::UnableToExtractKey => {
            AppError::Internal("Unable to resolve client network identity".to_owned())
                .into_response()
        }
        GovernorError::Other { code, msg, headers } => {
            let mut response = if code == StatusCode::TOO_MANY_REQUESTS {
                AppError::RateLimited.into_response()
            } else {
                AppError::Internal(msg.unwrap_or_else(|| "Rate limit middleware error".to_owned()))
                    .into_response()
            };
            if let Some(extra_headers) = headers {
                response.headers_mut().extend(extra_headers);
            }
            response
        }
    }
}

fn clamp_zero_retry_header(
    response: &mut Response<Body>,
    header_name: &'static str,
    wait_time: u64,
) {
    let is_zero = response
        .headers()
        .get(header_name)
        .and_then(|value| value.to_str().ok())
        == Some("0");

    if is_zero && let Ok(value) = HeaderValue::from_str(&wait_time.max(1).to_string()) {
        response.headers_mut().insert(header_name, value);
    }
}

/// Map a `/api/v1` method and path onto its configured rate-limit tier.
#[must_use]
pub fn classify_v1_route(method: &Method, raw_path: &str) -> RateLimitTier {
    let trimmed = raw_path.strip_prefix("/api/v1").unwrap_or(raw_path);
    let normalized = trimmed.trim_end_matches('/');
    let path = if normalized.is_empty() {
        "/"
    } else {
        normalized
    };

    if *method == Method::POST && path == "/auth/login" {
        return RateLimitTier::AuthLogin;
    }
    if *method == Method::POST && path == "/auth/register" {
        return RateLimitTier::AuthRegister;
    }

    let is_sensitive = (*method == Method::POST
        && (path == "/auth/change-password" || path == "/vault" || path == "/activity/events"))
        || (*method == Method::PUT && path == "/vault/re-encrypt")
        || (*method == Method::DELETE && has_non_empty_segment_after(path, "/auth/sessions/"))
        || (*method == Method::PATCH && has_admin_user_status_path(path));

    if is_sensitive {
        RateLimitTier::SensitiveMutation
    } else {
        RateLimitTier::GeneralApi
    }
}

fn has_non_empty_segment_after(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
}

fn has_admin_user_status_path(path: &str) -> bool {
    path.strip_prefix("/admin/users/")
        .and_then(|rest| rest.strip_suffix("/status"))
        .is_some_and(|user_id| !user_id.is_empty() && !user_id.contains('/'))
}

fn sanitize_audit_path(raw_path: &str) -> String {
    let trimmed = raw_path.split('?').next().unwrap_or("/");
    let capped: String = trimmed.chars().take(MAX_AUDIT_PATH_LEN).collect();
    if capped.is_empty() {
        "/".to_owned()
    } else {
        capped
    }
}

/// Enforce route-tier `tower_governor` limits and record `rate_limited` server audit events.
pub async fn rate_limit_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let tier = classify_v1_route(request.method(), request.uri().path());
    let client_ip = state.rate_limiters().extract_ip(&request);
    let method = request.method().as_str().to_owned();
    let path = sanitize_audit_path(request.uri().path());

    let governor_service = state.rate_limiters().layer_for(tier).clone().layer(next);
    let mut response = match governor_service.oneshot(request).await {
        Ok(resp) => resp,
        Err(infallible) => match infallible {},
    };

    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        let recorded_tier = response
            .extensions_mut()
            .remove::<RateLimitHit>()
            .map_or(tier, |hit| hit.tier);

        record_server_event_best_effort(
            state.db(),
            None,
            event_type::RATE_LIMITED,
            client_ip,
            json!({
                "tier": recorded_tier.as_str(),
                "method": method,
                "path": path,
            }),
        )
        .await;
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_classification_matches_api_contract_tiers() {
        assert_eq!(
            classify_v1_route(&Method::POST, "/auth/login"),
            RateLimitTier::AuthLogin
        );
        assert_eq!(
            classify_v1_route(&Method::POST, "/api/v1/auth/login"),
            RateLimitTier::AuthLogin
        );
        assert_eq!(
            classify_v1_route(&Method::POST, "/auth/register"),
            RateLimitTier::AuthRegister
        );

        assert_eq!(
            classify_v1_route(&Method::POST, "/auth/change-password"),
            RateLimitTier::SensitiveMutation
        );
        assert_eq!(
            classify_v1_route(
                &Method::DELETE,
                "/auth/sessions/11111111-1111-1111-1111-111111111111"
            ),
            RateLimitTier::SensitiveMutation
        );
        assert_eq!(
            classify_v1_route(&Method::POST, "/vault"),
            RateLimitTier::SensitiveMutation
        );
        assert_eq!(
            classify_v1_route(&Method::PUT, "/vault/re-encrypt"),
            RateLimitTier::SensitiveMutation
        );
        assert_eq!(
            classify_v1_route(&Method::POST, "/activity/events"),
            RateLimitTier::SensitiveMutation
        );
        assert_eq!(
            classify_v1_route(
                &Method::PATCH,
                "/admin/users/11111111-1111-1111-1111-111111111111/status"
            ),
            RateLimitTier::SensitiveMutation
        );

        assert_eq!(
            classify_v1_route(&Method::GET, "/vault"),
            RateLimitTier::GeneralApi
        );
        assert_eq!(
            classify_v1_route(&Method::GET, "/vault/items"),
            RateLimitTier::GeneralApi
        );
        assert_eq!(
            classify_v1_route(&Method::POST, "/vault/items"),
            RateLimitTier::GeneralApi
        );
        assert_eq!(
            classify_v1_route(&Method::GET, "/auth/me"),
            RateLimitTier::GeneralApi
        );
        assert_eq!(
            classify_v1_route(&Method::GET, "/admin/dashboard"),
            RateLimitTier::GeneralApi
        );
        assert_eq!(
            classify_v1_route(&Method::GET, "/health"),
            RateLimitTier::GeneralApi
        );
    }

    #[test]
    fn ip_extractor_ignores_spoofed_forwarding_headers_and_fails_closed_in_prod() {
        let dev_extractor = ClientIpKeyExtractor::new(true);
        let prod_extractor = ClientIpKeyExtractor::new(false);

        let mut req = Request::builder()
            .header("x-forwarded-for", "203.0.113.99")
            .header("x-real-ip", "203.0.113.100")
            .body(())
            .expect("request builds");

        assert!(matches!(
            prod_extractor.extract(&req),
            Err(GovernorError::UnableToExtractKey)
        ));
        assert_eq!(
            dev_extractor.extract(&req).expect("dev loopback fallback"),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 42], 51234))));
        assert_eq!(
            prod_extractor
                .extract(&req)
                .expect("connect info preferred over spoofed headers"),
            IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 42))
        );
    }
}
