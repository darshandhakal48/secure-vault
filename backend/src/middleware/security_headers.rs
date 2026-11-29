//! Baseline defensive HTTP response headers and sensitive header marking.

use http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use http::{HeaderName, HeaderValue};
use tower_http::set_header::SetResponseHeaderLayer;

/// Sensitive request headers masked from `Debug`/tracing output by `tower-http`.
pub fn sensitive_request_headers() -> [HeaderName; 3] {
    [
        AUTHORIZATION,
        COOKIE,
        HeaderName::from_static("x-csrf-token"),
    ]
}

/// Sensitive response headers masked from `Debug`/tracing output by `tower-http`.
pub fn sensitive_response_headers() -> [HeaderName; 1] {
    [SET_COOKIE]
}

/// Prevent MIME-type sniffing on API responses.
#[must_use]
pub fn content_type_options_layer() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    )
}

/// Block framing of API endpoints in third-party contexts.
#[must_use]
pub fn frame_options_layer() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    )
}

/// Prevent referrer leakage from API responses.
#[must_use]
pub fn referrer_policy_layer() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    )
}

/// Disable intermediate caching of dynamic API responses.
#[must_use]
pub fn cache_control_layer() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    )
}

/// Restrict powerful browser features on API responses.
#[must_use]
pub fn permissions_policy_layer() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    )
}
