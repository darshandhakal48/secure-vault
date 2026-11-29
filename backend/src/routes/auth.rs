//! `/api/v1/auth` route definitions.

use axum::Router;
use axum::routing::{delete, get, post};

use crate::handlers::auth::{
    change_password, get_csrf, list_sessions, login, logout, me, register, revoke_session,
};
use crate::state::AppState;

/// Mount authentication and session management routes under `/auth`.
pub fn auth_routes() -> Router<AppState> {
    Router::new()
        .route("/csrf", get(get_csrf))
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/sessions", get(list_sessions))
        .route("/sessions/{id}", delete(revoke_session))
        .route("/change-password", post(change_password))
}
