//! Request correlation ID validation, generation, and propagation middleware.

use axum::extract::Request;
use axum::http::HeaderName;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use uuid::Uuid;

pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");
const CANONICAL_UUID_LEN: usize = 36;

/// Validated correlation identifier attached to the current HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub String);

impl RequestId {
    /// Generate a fresh CSPRNG UUIDv4 correlation identifier.
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::new_v4().hyphenated().to_string())
    }

    /// Access the canonical UUID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validate a client-supplied request ID strictly as a 36-character canonical hyphenated UUID.
///
/// Rejects arbitrary strings, control characters, oversized headers, braced/URN forms,
/// and compact non-hyphenated hex to prevent log/header injection.
#[must_use]
pub fn parse_valid_request_id(raw: &str) -> Option<String> {
    if raw.len() != CANONICAL_UUID_LEN {
        return None;
    }

    if !raw.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return None;
    }

    // Ensure exact 8-4-4-4-12 hyphen positions
    let bytes = raw.as_bytes();
    if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
        return None;
    }

    let parsed = Uuid::parse_str(raw).ok()?;
    Some(parsed.hyphenated().to_string())
}

/// Attach a validated or newly generated `RequestId` to the request and response `x-request-id` header.
pub async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let resolved_id = request
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|val| val.to_str().ok())
        .and_then(parse_valid_request_id)
        .map_or_else(RequestId::generate, RequestId);

    request.extensions_mut().insert(resolved_id.clone());

    let mut response = next.run(request).await;
    if let Ok(header_val) = HeaderValue::from_str(resolved_id.as_str()) {
        response.headers_mut().insert(REQUEST_ID_HEADER, header_val);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical_uuid_and_normalizes_case() {
        let input = "550E8400-E29B-41D4-A716-446655440000";
        assert_eq!(
            parse_valid_request_id(input),
            Some("550e8400-e29b-41d4-a716-446655440000".to_owned())
        );
    }

    #[test]
    fn rejects_arbitrary_oversized_or_non_canonical_request_ids() {
        assert_eq!(parse_valid_request_id("arbitrary-id"), None);
        assert_eq!(
            parse_valid_request_id("550e8400e29b41d4a716446655440000"),
            None
        );
        assert_eq!(
            parse_valid_request_id("{550e8400-e29b-41d4-a716-446655440000}"),
            None
        );
        assert_eq!(
            parse_valid_request_id("550e8400-e29b-41d4-a716-446655440000\r\n"),
            None
        );
    }
}
