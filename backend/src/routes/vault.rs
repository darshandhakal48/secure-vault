//! `/api/v1/vault` route definitions (standard `64 KiB` tier and `2 MiB` re-encrypt exception).

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, put};
use tower_http::limit::RequestBodyLimitLayer;

use crate::handlers::vault::{
    create_vault_item, delete_vault_item, get_vault, get_vault_item, initialize_vault,
    list_vault_items, reencrypt_vault, update_vault_item,
};
use crate::state::AppState;

/// Dedicated `2 MiB` body cap exclusively for `PUT /api/v1/vault/re-encrypt` (`API_CONTRACT.md`).
pub const REENCRYPT_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;

/// Mount `/vault` routes, keeping `PUT /re-encrypt` on `2 MiB` and all others on `default_limit`.
pub fn vault_routes(default_limit: usize) -> Router<AppState> {
    let standard = Router::new()
        .route("/", get(get_vault).post(initialize_vault))
        .route("/items", get(list_vault_items).post(create_vault_item))
        .route(
            "/items/{id}",
            get(get_vault_item)
                .put(update_vault_item)
                .delete(delete_vault_item),
        )
        .layer(RequestBodyLimitLayer::new(default_limit));

    let reencrypt = Router::new()
        .route("/re-encrypt", put(reencrypt_vault))
        .layer(RequestBodyLimitLayer::new(REENCRYPT_BODY_LIMIT_BYTES))
        .layer(DefaultBodyLimit::max(REENCRYPT_BODY_LIMIT_BYTES));

    standard.merge(reencrypt)
}
