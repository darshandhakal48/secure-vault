//! Authentication and session management HTTP handlers.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum_extra::extract::cookie::CookieJar;
use uuid::Uuid;

use crate::dto::ApiResponse;
use crate::dto::auth::{
    ChangePasswordRequest, CsrfTokenResponse, EmptyData, LoginRequest, LoginResponse, MeResponse,
    RegisterRequest, RegisterResponse, RevokeSessionResponse, SessionListResponse,
};
use crate::errors::AppError;
use crate::middleware::auth::{AuthenticatedUser, resolve_csrf_subject};
use crate::services::auth as auth_service;
use crate::services::jwt::JwtService;
use crate::state::AppState;
use crate::utils::extractors::{OptionalClientIp, ValidatedJson, ValidatedPath};

/// Issue a `sv_csrf` double-submit cookie and `{ csrfToken }` body (`GET /api/v1/auth/csrf`).
pub async fn get_csrf(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<(CookieJar, Json<ApiResponse<CsrfTokenResponse>>), AppError> {
    let subject = resolve_csrf_subject(&state, &jar).await?;
    let token = state.csrf().issue_token(&subject)?;
    let cookie = state
        .csrf()
        .csrf_cookie(token.clone(), state.settings().cookie_secure);

    Ok((
        jar.add(cookie),
        Json(ApiResponse::ok(
            CsrfTokenResponse { csrf_token: token },
            "CSRF token issued",
        )),
    ))
}

/// Register a new Regular User account (`POST /api/v1/auth/register`).
pub async fn register(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    ValidatedJson(payload): ValidatedJson<RegisterRequest>,
) -> Result<(StatusCode, Json<ApiResponse<RegisterResponse>>), AppError> {
    let created = auth_service::register_user(&state, client_ip, payload).await?;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::ok(created, "Account registered successfully")),
    ))
}

/// Authenticate user credentials, establish an `HttpOnly` session cookie, and rotate CSRF (`POST /api/v1/auth/login`).
pub async fn login(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    jar: CookieJar,
    ValidatedJson(payload): ValidatedJson<LoginRequest>,
) -> Result<(CookieJar, Json<ApiResponse<LoginResponse>>), AppError> {
    let outcome = auth_service::login_user(&state, client_ip, payload).await?;
    let cookie_secure = state.settings().cookie_secure;
    let session_cookie = state.jwt().session_cookie(outcome.jwt_token, cookie_secure);
    let csrf_cookie = state.csrf().csrf_cookie(outcome.csrf_token, cookie_secure);

    Ok((
        jar.add(session_cookie).add(csrf_cookie),
        Json(ApiResponse::ok(outcome.body, "Signed in successfully")),
    ))
}

/// Revoke the current session, clear `sv_session`, and rotate CSRF to `"anon"` (`POST /api/v1/auth/logout`).
pub async fn logout(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    jar: CookieJar,
    auth: AuthenticatedUser,
) -> Result<(CookieJar, Json<ApiResponse<EmptyData>>), AppError> {
    let anon_csrf = auth_service::logout_user(&state, client_ip, &auth).await?;
    let cookie_secure = state.settings().cookie_secure;
    let updated_jar = jar
        .add(JwtService::clearing_cookie(cookie_secure))
        .add(state.csrf().csrf_cookie(anon_csrf, cookie_secure));

    Ok((
        updated_jar,
        Json(ApiResponse::ok(
            EmptyData::default(),
            "Signed out successfully",
        )),
    ))
}

/// Return current authenticated account summary (`GET /api/v1/auth/me`).
pub async fn me(auth: AuthenticatedUser) -> Json<ApiResponse<MeResponse>> {
    Json(ApiResponse::ok(
        MeResponse {
            id: auth.user_id,
            email: auth.email,
            role: auth.role,
            status: auth.status,
            has_vault: auth.has_vault,
            created_at: auth.created_at,
        },
        "Authenticated user retrieved",
    ))
}

/// List recent and active sessions owned by the current user (`GET /api/v1/auth/sessions`).
pub async fn list_sessions(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<Json<ApiResponse<SessionListResponse>>, AppError> {
    let sessions = auth_service::list_sessions(&state, &auth).await?;
    Ok(Json(ApiResponse::ok(
        sessions,
        "Sessions retrieved successfully",
    )))
}

/// Revoke an owned session by ID, clearing cookies if it is the caller's current session (`DELETE /api/v1/auth/sessions/{id}`).
pub async fn revoke_session(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    jar: CookieJar,
    auth: AuthenticatedUser,
    ValidatedPath(session_id): ValidatedPath<Uuid>,
) -> Result<(CookieJar, Json<ApiResponse<RevokeSessionResponse>>), AppError> {
    let (outcome, maybe_anon_csrf) =
        auth_service::revoke_session(&state, client_ip, &auth, session_id).await?;
    let cookie_secure = state.settings().cookie_secure;

    let updated_jar = match maybe_anon_csrf {
        Some(anon_csrf) => jar
            .add(JwtService::clearing_cookie(cookie_secure))
            .add(state.csrf().csrf_cookie(anon_csrf, cookie_secure)),
        None => jar,
    };

    Ok((
        updated_jar,
        Json(ApiResponse::ok(outcome, "Session revoked successfully")),
    ))
}

/// Update Account Password, revoke all sessions, and clear auth cookies (`POST /api/v1/auth/change-password`).
pub async fn change_password(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    jar: CookieJar,
    auth: AuthenticatedUser,
    ValidatedJson(payload): ValidatedJson<ChangePasswordRequest>,
) -> Result<(CookieJar, Json<ApiResponse<EmptyData>>), AppError> {
    let anon_csrf =
        auth_service::change_account_password(&state, client_ip, &auth, payload).await?;
    let cookie_secure = state.settings().cookie_secure;
    let updated_jar = jar
        .add(JwtService::clearing_cookie(cookie_secure))
        .add(state.csrf().csrf_cookie(anon_csrf, cookie_secure));

    Ok((
        updated_jar,
        Json(ApiResponse::ok(
            EmptyData::default(),
            "Account password updated; please sign in again",
        )),
    ))
}
