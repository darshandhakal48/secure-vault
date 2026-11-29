//! Authentication, session management, admin status, and admin seeding business logic.

use std::net::IpAddr;

use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::{AdminSeedSettings, MAX_ACCOUNT_PASSWORD_LEN};
use crate::dto::auth::{
    AdminUserStatusResponse, ChangePasswordRequest, LoginRequest, LoginResponse, LoginUserDto,
    RegisterRequest, RegisterResponse, RevokeSessionResponse, SessionListResponse,
    SessionSummaryDto,
};
use crate::errors::AppError;
use crate::middleware::auth::AuthenticatedUser;
use crate::models::{UserRole, UserRow, UserStatus};
use crate::repositories::audit_logs::{event_type, record_server_event};
use crate::repositories::begin_tx;
use crate::repositories::sessions::{
    create_session, list_user_sessions, revoke_all_user_sessions, revoke_session_by_id,
    revoke_session_by_token_id,
};
use crate::repositories::users::{
    create_user, find_user_by_email, find_user_by_id_for_update, update_password_hash,
    update_user_status, upsert_seed_admin, user_has_vault,
};
use crate::services::csrf::CSRF_ANON_SUBJECT;
use crate::services::password::PasswordService;
use crate::state::AppState;
use crate::utils::validation::{normalize_and_validate_email, validate_account_password};

const MAX_SESSIONS_RETURNED: i64 = 50;

/// Outcome produced after authenticating user credentials and creating a session.
#[derive(Debug, Clone)]
pub struct LoginSuccessOutcome {
    pub body: LoginResponse,
    pub jwt_token: String,
    pub csrf_token: String,
}

/// Register a new Regular User account (`role = "user"`) without establishing a session.
pub async fn register_user(
    state: &AppState,
    client_ip: Option<IpAddr>,
    req: RegisterRequest,
) -> Result<RegisterResponse, AppError> {
    let email = normalize_and_validate_email(&req.email)
        .map_err(|msg| AppError::Validation(msg.to_owned()))?;
    validate_account_password(&req.password).map_err(|msg| AppError::Validation(msg.to_owned()))?;

    let password_hash = state.password().hash_password(&req.password).await?;
    let user_id = Uuid::new_v4();

    let mut tx = begin_tx(state.db()).await?;
    let user = create_user(&mut tx, user_id, &email, &password_hash, UserRole::User).await?;
    record_server_event(
        &mut tx,
        Some(user.id),
        event_type::USER_REGISTERED,
        client_ip,
        json!({ "role": UserRole::User.as_str() }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(crate::repositories::map_sqlx_error)?;

    let role = user.role_enum()?;

    Ok(RegisterResponse {
        id: user.id,
        email: user.email,
        role,
    })
}

/// Authenticate Account Password credentials, record server-verified audit logs, and open a session.
pub async fn login_user(
    state: &AppState,
    client_ip: Option<IpAddr>,
    req: LoginRequest,
) -> Result<LoginSuccessOutcome, AppError> {
    let email = normalize_and_validate_email(&req.email)
        .map_err(|msg| AppError::Validation(msg.to_owned()))?;

    let pwd_chars = req.password.chars().count();
    if req.password.is_empty() || pwd_chars > MAX_ACCOUNT_PASSWORD_LEN {
        return Err(AppError::Validation(
            "Password must not be empty or exceed 128 characters".to_owned(),
        ));
    }

    let Some(user) = find_user_by_email(state.db(), &email).await? else {
        state.password().verify_dummy(&req.password).await?;
        let mut tx = begin_tx(state.db()).await?;
        record_server_event(
            &mut tx,
            None,
            event_type::LOGIN_FAILED,
            client_ip,
            json!({ "reason": "invalid_credentials", "email_known": false }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(crate::repositories::map_sqlx_error)?;
        return Err(AppError::Unauthorized);
    };

    let password_valid = state
        .password()
        .verify_password(&req.password, &user.password_hash)
        .await?;

    if !password_valid {
        let mut tx = begin_tx(state.db()).await?;
        record_server_event(
            &mut tx,
            Some(user.id),
            event_type::LOGIN_FAILED,
            client_ip,
            json!({ "reason": "invalid_credentials", "email_known": true }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(crate::repositories::map_sqlx_error)?;
        return Err(AppError::Unauthorized);
    }

    let role = user.role_enum()?;
    let status = user.status_enum()?;
    if status != UserStatus::Active {
        let mut tx = begin_tx(state.db()).await?;
        record_server_event(
            &mut tx,
            Some(user.id),
            event_type::LOGIN_FAILED,
            client_ip,
            json!({ "reason": "account_inactive", "email_known": true }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(crate::repositories::map_sqlx_error)?;
        return Err(AppError::Unauthorized);
    }

    let session_id = Uuid::new_v4();
    let token_id = Uuid::new_v4();
    let now = OffsetDateTime::now_utc();
    let (jwt_token, expires_at) = state.jwt().issue_token(user.id, token_id, now)?;
    let csrf_token = state.csrf().issue_token(&token_id.to_string())?;
    let has_vault = if role == UserRole::User {
        user_has_vault(state.db(), user.id).await?
    } else {
        false
    };

    let mut tx = begin_tx(state.db()).await?;
    create_session(&mut tx, session_id, user.id, token_id, expires_at).await?;
    record_server_event(
        &mut tx,
        Some(user.id),
        event_type::LOGIN_SUCCESS,
        client_ip,
        json!({ "session_id": session_id }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(crate::repositories::map_sqlx_error)?;

    Ok(LoginSuccessOutcome {
        body: LoginResponse {
            user: LoginUserDto {
                id: user.id,
                email: user.email,
                role,
                status,
                has_vault,
            },
        },
        jwt_token,
        csrf_token,
    })
}

/// Revoke the caller's current session (`jti`) and mint an anonymous CSRF token for logout cleanup.
pub async fn logout_user(
    state: &AppState,
    client_ip: Option<IpAddr>,
    auth: &AuthenticatedUser,
) -> Result<String, AppError> {
    let mut tx = begin_tx(state.db()).await?;
    let revoked_id = revoke_session_by_token_id(&mut tx, auth.user_id, auth.jti).await?;
    record_server_event(
        &mut tx,
        Some(auth.user_id),
        event_type::LOGOUT,
        client_ip,
        json!({ "session_id": revoked_id }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(crate::repositories::map_sqlx_error)?;

    state.csrf().issue_token(CSRF_ANON_SUBJECT)
}

/// List recent and active sessions for the authenticated user without exposing `token_id`.
pub async fn list_sessions(
    state: &AppState,
    auth: &AuthenticatedUser,
) -> Result<SessionListResponse, AppError> {
    let rows = list_user_sessions(state.db(), auth.user_id, MAX_SESSIONS_RETURNED).await?;
    let sessions = rows
        .into_iter()
        .map(|row| SessionSummaryDto {
            id: row.id,
            is_current: row.token_id == auth.jti,
            created_at: row.created_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
        })
        .collect();

    Ok(SessionListResponse { sessions })
}

/// Revoke a specific session owned by the caller (returns `404` for missing or cross-user IDs).
pub async fn revoke_session(
    state: &AppState,
    client_ip: Option<IpAddr>,
    auth: &AuthenticatedUser,
    session_id: Uuid,
) -> Result<(RevokeSessionResponse, Option<String>), AppError> {
    let mut tx = begin_tx(state.db()).await?;
    let Some((row, newly_revoked)) =
        revoke_session_by_id(&mut tx, auth.user_id, session_id).await?
    else {
        return Err(AppError::NotFound);
    };

    if newly_revoked {
        record_server_event(
            &mut tx,
            Some(auth.user_id),
            event_type::SESSION_REVOKED,
            client_ip,
            json!({ "revoked_session_id": row.id }),
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(crate::repositories::map_sqlx_error)?;

    let is_current = row.token_id == auth.jti;
    let rotated_anon_csrf = if is_current {
        Some(state.csrf().issue_token(CSRF_ANON_SUBJECT)?)
    } else {
        None
    };

    Ok((
        RevokeSessionResponse {
            id: row.id,
            is_current,
        },
        rotated_anon_csrf,
    ))
}

/// Verify the current Account Password, persist the new Argon2id hash, and revoke all user sessions.
pub async fn change_account_password(
    state: &AppState,
    client_ip: Option<IpAddr>,
    auth: &AuthenticatedUser,
    req: ChangePasswordRequest,
) -> Result<String, AppError> {
    let cur_len = req.current_password.chars().count();
    if req.current_password.is_empty() || cur_len > MAX_ACCOUNT_PASSWORD_LEN {
        return Err(AppError::Validation(
            "Current password must not be empty or exceed 128 characters".to_owned(),
        ));
    }

    validate_account_password(&req.new_password)
        .map_err(|msg| AppError::Validation(msg.to_owned()))?;

    if req.new_password == req.current_password {
        return Err(AppError::Validation(
            "New password must differ from current password".to_owned(),
        ));
    }

    let user = find_user_by_email(state.db(), &auth.email)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let current_ok = state
        .password()
        .verify_password(&req.current_password, &user.password_hash)
        .await?;
    if !current_ok {
        return Err(AppError::Unauthorized);
    }

    let new_hash = state.password().hash_password(&req.new_password).await?;

    let mut tx = begin_tx(state.db()).await?;
    let updated = update_password_hash(&mut tx, auth.user_id, &new_hash).await?;
    if !updated {
        return Err(AppError::Unauthorized);
    }
    let revoked_count = revoke_all_user_sessions(&mut tx, auth.user_id).await?;
    record_server_event(
        &mut tx,
        Some(auth.user_id),
        event_type::ACCOUNT_PASSWORD_CHANGED,
        client_ip,
        json!({ "revoked_sessions": revoked_count }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(crate::repositories::map_sqlx_error)?;

    state.csrf().issue_token(CSRF_ANON_SUBJECT)
}

/// Update another user's status (`active` / `inactive`) and revoke all sessions on deactivation.
pub async fn admin_update_user_status(
    state: &AppState,
    client_ip: Option<IpAddr>,
    admin: &AuthenticatedUser,
    target_user_id: Uuid,
    new_status: UserStatus,
) -> Result<AdminUserStatusResponse, AppError> {
    if target_user_id == admin.user_id {
        return Err(AppError::Forbidden(
            "Administrators cannot modify their own account status".to_owned(),
        ));
    }

    let mut tx = begin_tx(state.db()).await?;
    if find_user_by_id_for_update(&mut tx, target_user_id)
        .await?
        .is_none()
    {
        return Err(AppError::NotFound);
    }

    let updated = update_user_status(&mut tx, target_user_id, new_status)
        .await?
        .ok_or(AppError::NotFound)?;

    let revoked_sessions = if new_status == UserStatus::Inactive {
        revoke_all_user_sessions(&mut tx, target_user_id).await?
    } else {
        0
    };

    record_server_event(
        &mut tx,
        Some(admin.user_id),
        event_type::ADMIN_USER_STATUS_CHANGED,
        client_ip,
        json!({
            "target_user_id": target_user_id,
            "new_status": new_status.as_str(),
            "revoked_sessions": revoked_sessions,
        }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(crate::repositories::map_sqlx_error)?;

    let role = updated.role_enum()?;
    let status = updated.status_enum()?;

    Ok(AdminUserStatusResponse {
        id: updated.id,
        email: updated.email,
        role,
        status,
        revoked_sessions,
    })
}

/// Idempotently seed the administrator account used for initial administrative workflows.
pub async fn seed_admin_account(
    pool: &PgPool,
    password_service: &PasswordService,
    seed_cfg: &AdminSeedSettings,
) -> Result<UserRow, AppError> {
    let password_hash = password_service.hash_password(&seed_cfg.password).await?;
    let mut tx = begin_tx(pool).await?;
    let admin = upsert_seed_admin(&mut tx, Uuid::new_v4(), &seed_cfg.email, &password_hash).await?;
    tx.commit()
        .await
        .map_err(crate::repositories::map_sqlx_error)?;
    Ok(admin)
}
