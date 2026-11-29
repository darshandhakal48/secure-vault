//! `/api/v1/admin` route definitions.

use axum::Router;
use axum::routing::{get, patch};

use crate::handlers::admin::{get_dashboard, list_security_events, list_users, update_user_status};
use crate::state::AppState;

/// Mount administrative routes under `/admin`.
pub fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/dashboard", get(get_dashboard))
        .route("/users", get(list_users))
        .route("/users/{id}/status", patch(update_user_status))
        .route("/security-events", get(list_security_events))
}
