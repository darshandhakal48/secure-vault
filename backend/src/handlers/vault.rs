//! Encrypted vault initialization, item CRUD, and atomic re-encryption HTTP handlers.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use uuid::Uuid;

use crate::dto::ApiResponse;
use crate::dto::auth::EmptyData;
use crate::dto::vault::{
    CreateVaultItemRequest, InitializeVaultRequest, ReencryptVaultRequest, UpdateVaultItemRequest,
    VaultDto, VaultItemDto, VaultItemsListResponse, VaultItemsQuery,
};
use crate::errors::AppError;
use crate::middleware::auth::RequireRegularUser;
use crate::services::vault as vault_service;
use crate::state::AppState;
use crate::utils::extractors::{OptionalClientIp, ValidatedJson, ValidatedPath, ValidatedQuery};

/// Initialize the Regular User's single personal Vault (`POST /api/v1/vault`).
pub async fn initialize_vault(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedJson(payload): ValidatedJson<InitializeVaultRequest>,
) -> Result<(StatusCode, Json<ApiResponse<VaultDto>>), AppError> {
    let vault = vault_service::initialize_vault(&state, client_ip, &user, payload).await?;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::ok(vault, "Vault initialized successfully")),
    ))
}

/// Retrieve vault key-derivation metadata and encrypted sentinel (`GET /api/v1/vault`).
pub async fn get_vault(
    State(state): State<AppState>,
    RequireRegularUser(user): RequireRegularUser,
) -> Result<Json<ApiResponse<VaultDto>>, AppError> {
    let vault = vault_service::get_vault(&state, &user).await?;
    Ok(Json(ApiResponse::ok(vault, "Vault retrieved successfully")))
}

/// List bounded opaque encrypted Vault Items owned by caller (`GET /api/v1/vault/items`).
pub async fn list_vault_items(
    State(state): State<AppState>,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedQuery(query): ValidatedQuery<VaultItemsQuery>,
) -> Result<Json<ApiResponse<VaultItemsListResponse>>, AppError> {
    let items = vault_service::list_vault_items(&state, &user, query).await?;
    Ok(Json(ApiResponse::ok(
        items,
        "Vault items retrieved successfully",
    )))
}

/// Persist a new opaque encrypted Vault Item (`POST /api/v1/vault/items`).
pub async fn create_vault_item(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedJson(payload): ValidatedJson<CreateVaultItemRequest>,
) -> Result<(StatusCode, Json<ApiResponse<VaultItemDto>>), AppError> {
    let item = vault_service::create_vault_item(&state, client_ip, &user, payload).await?;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::ok(item, "Vault item created successfully")),
    ))
}

/// Retrieve a single encrypted Vault Item owned by caller (`GET /api/v1/vault/items/{id}`).
pub async fn get_vault_item(
    State(state): State<AppState>,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedPath(item_id): ValidatedPath<Uuid>,
) -> Result<Json<ApiResponse<VaultItemDto>>, AppError> {
    let item = vault_service::get_vault_item(&state, &user, item_id).await?;
    Ok(Json(ApiResponse::ok(
        item,
        "Vault item retrieved successfully",
    )))
}

/// Update an owned encrypted Vault Item (`PUT /api/v1/vault/items/{id}`).
pub async fn update_vault_item(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedPath(item_id): ValidatedPath<Uuid>,
    ValidatedJson(payload): ValidatedJson<UpdateVaultItemRequest>,
) -> Result<Json<ApiResponse<VaultItemDto>>, AppError> {
    let item = vault_service::update_vault_item(&state, client_ip, &user, item_id, payload).await?;
    Ok(Json(ApiResponse::ok(
        item,
        "Vault item updated successfully",
    )))
}

/// Delete an owned encrypted Vault Item (`DELETE /api/v1/vault/items/{id}`).
pub async fn delete_vault_item(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedPath(item_id): ValidatedPath<Uuid>,
) -> Result<Json<ApiResponse<EmptyData>>, AppError> {
    vault_service::delete_vault_item(&state, client_ip, &user, item_id).await?;
    Ok(Json(ApiResponse::ok(
        EmptyData::default(),
        "Vault item deleted successfully",
    )))
}

/// Atomically re-encrypt all vault items under a new Master Password (`PUT /api/v1/vault/re-encrypt`).
pub async fn reencrypt_vault(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    RequireRegularUser(user): RequireRegularUser,
    ValidatedJson(payload): ValidatedJson<ReencryptVaultRequest>,
) -> Result<Json<ApiResponse<VaultDto>>, AppError> {
    let vault = vault_service::reencrypt_vault(&state, client_ip, &user, payload).await?;
    Ok(Json(ApiResponse::ok(
        vault,
        "Vault re-encrypted successfully",
    )))
}
