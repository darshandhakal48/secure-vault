//! `/api/v1/activity` route definitions.

use axum::Router;
use axum::routing::{get, post};

use crate::handlers::activity::{list_activity, record_client_event};
use crate::state::AppState;

/// Mount personal Activity History and allowlisted client-reported event routes under `/activity`.
pub fn activity_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list_activity))
        .route("/events", post(record_client_event))
}
