//! Strict Origin header validation and HMAC-bound double-submit CSRF middleware.

use axum::extract::{Request, State};
use axum::http::{Method, header::ORIGIN};
use axum::middleware::Next;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;

use crate::errors::AppError;
use crate::middleware::auth::resolve_csrf_subject;
use crate::services::csrf::{CSRF_COOKIE_NAME, CSRF_HEADER_NAME};
use crate::state::AppState;

/// Enforce strict `Origin` matching and constant-time HMAC CSRF validation on mutations.
pub async fn csrf_and_origin_guard(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, AppError> {
    if !requires_mutation_protection(request.method()) {
        return Ok(next.run(request).await);
    }

    let origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|val| val.to_str().ok())
        .ok_or(AppError::OriginForbidden)?;

    if origin != state.settings().allowed_origin {
        return Err(AppError::OriginForbidden);
    }

    let jar = CookieJar::from_headers(request.headers());
    let cookie_token = jar
        .get(CSRF_COOKIE_NAME)
        .map(|cookie| cookie.value())
        .ok_or(AppError::CsrfInvalid)?;

    let header_token = request
        .headers()
        .get(CSRF_HEADER_NAME)
        .and_then(|val| val.to_str().ok())
        .ok_or(AppError::CsrfInvalid)?;

    let subject = resolve_csrf_subject(&state, &jar).await?;
    if !state
        .csrf()
        .verify_token(cookie_token, header_token, &subject)
    {
        return Err(AppError::CsrfInvalid);
    }

    Ok(next.run(request).await)
}

fn requires_mutation_protection(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}
