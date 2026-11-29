//! Vault initialization, opaque encrypted item CRUD, and atomic Master Password re-encryption.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde_json::json;
use uuid::Uuid;

use crate::dto::vault::{
    CreateVaultItemRequest, InitializeVaultRequest, KdfParamsDto, ReencryptVaultRequest,
    UpdateVaultItemRequest, VaultDto, VaultItemDto, VaultItemsListResponse, VaultItemsQuery,
};
use crate::errors::AppError;
use crate::middleware::auth::AuthenticatedUser;
use crate::models::{VaultItemRow, VaultRow};
use crate::repositories::audit_logs::{event_type, record_server_event};
use crate::repositories::vault_items::{
    create_vault_item as repo_create_item, delete_vault_item as repo_delete_item,
    find_vault_item_by_id_and_user, list_vault_items_by_user, lock_vault_item_ids_for_update,
    update_reencrypted_item, update_vault_item as repo_update_item,
};
use crate::repositories::vaults::{
    create_vault as repo_create_vault, find_vault_by_user_id, find_vault_by_user_id_for_update,
    update_vault_reencryption,
};
use crate::repositories::{begin_tx, map_sqlx_error};
use crate::state::AppState;
use crate::utils::validation::{
    AES_GCM_NONCE_BYTE_LEN, ENCRYPTION_ALGORITHM_AES_256_GCM, KDF_SALT_BYTE_LEN,
    SENTINEL_MAX_BYTE_LEN, SENTINEL_MIN_BYTE_LEN, VAULT_ITEM_CIPHERTEXT_MAX_BYTE_LEN,
    VAULT_ITEM_CIPHERTEXT_MIN_BYTE_LEN, decode_base64_bounded, decode_base64_exact, encode_base64,
    validate_pagination, validate_schema_version, validate_uuid_v4, validate_vault_crypto_metadata,
};

const DEFAULT_ITEMS_LIMIT: i64 = 200;
const MAX_ITEMS_LIMIT: i64 = 500;

struct ValidatedVaultCryptoInputs {
    kdf_params_json: serde_json::Value,
    kdf_salt: Vec<u8>,
    encrypted_sentinel: Vec<u8>,
    verification_nonce: Vec<u8>,
}

struct ValidatedReencryptItem {
    id: Uuid,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    schema_version: i32,
}

fn validate_and_decode_vault_inputs(
    kdf_algorithm: &str,
    kdf_params: &KdfParamsDto,
    kdf_salt_b64: &str,
    encryption_algorithm: &str,
    encrypted_sentinel_b64: &str,
    verification_nonce_b64: &str,
) -> Result<ValidatedVaultCryptoInputs, AppError> {
    validate_vault_crypto_metadata(
        kdf_algorithm,
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        encryption_algorithm,
    )?;

    let kdf_salt = decode_base64_exact(kdf_salt_b64, "kdf_salt", KDF_SALT_BYTE_LEN)?;
    let encrypted_sentinel = decode_base64_bounded(
        encrypted_sentinel_b64,
        "encrypted_sentinel",
        SENTINEL_MIN_BYTE_LEN,
        SENTINEL_MAX_BYTE_LEN,
    )?;
    let verification_nonce = decode_base64_exact(
        verification_nonce_b64,
        "verification_nonce",
        AES_GCM_NONCE_BYTE_LEN,
    )?;
    let kdf_params_json = serde_json::to_value(kdf_params)
        .map_err(|err| AppError::Internal(format!("kdf_params serialization failed: {err}")))?;

    Ok(ValidatedVaultCryptoInputs {
        kdf_params_json,
        kdf_salt,
        encrypted_sentinel,
        verification_nonce,
    })
}

fn validate_item_ciphertext_and_nonce(
    ciphertext_b64: &str,
    nonce_b64: &str,
    schema_version: i32,
) -> Result<(Vec<u8>, Vec<u8>, i32), AppError> {
    let valid_schema = validate_schema_version(schema_version)?;
    let ciphertext = decode_base64_bounded(
        ciphertext_b64,
        "ciphertext",
        VAULT_ITEM_CIPHERTEXT_MIN_BYTE_LEN,
        VAULT_ITEM_CIPHERTEXT_MAX_BYTE_LEN,
    )?;
    let nonce = decode_base64_exact(nonce_b64, "nonce", AES_GCM_NONCE_BYTE_LEN)?;
    Ok((ciphertext, nonce, valid_schema))
}

fn vault_row_to_dto(row: VaultRow) -> Result<VaultDto, AppError> {
    let kdf_params: KdfParamsDto = serde_json::from_value(row.kdf_params).map_err(|err| {
        AppError::Internal(format!("stored vault kdf_params JSON invalid: {err}"))
    })?;

    Ok(VaultDto {
        id: row.id,
        user_id: row.user_id,
        kdf_algorithm: row.kdf_algorithm,
        kdf_params,
        kdf_salt: encode_base64(&row.kdf_salt),
        encryption_algorithm: row.encryption_algorithm,
        encrypted_sentinel: encode_base64(&row.encrypted_sentinel),
        verification_nonce: encode_base64(&row.verification_nonce),
        key_version: row.key_version,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn vault_item_row_to_dto(row: VaultItemRow) -> VaultItemDto {
    VaultItemDto {
        id: row.id,
        vault_id: row.vault_id,
        user_id: row.user_id,
        ciphertext: encode_base64(&row.ciphertext),
        nonce: encode_base64(&row.nonce),
        schema_version: row.schema_version,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

/// Initialize the authenticated Regular User's single personal Vault (`POST /api/v1/vault`).
pub async fn initialize_vault(
    state: &AppState,
    client_ip: Option<IpAddr>,
    user: &AuthenticatedUser,
    req: InitializeVaultRequest,
) -> Result<VaultDto, AppError> {
    let inputs = validate_and_decode_vault_inputs(
        &req.kdf_algorithm,
        &req.kdf_params,
        &req.kdf_salt,
        &req.encryption_algorithm,
        &req.encrypted_sentinel,
        &req.verification_nonce,
    )?;

    let vault_id = Uuid::new_v4();
    let mut tx = begin_tx(state.db()).await?;
    let vault = repo_create_vault(
        &mut tx,
        vault_id,
        user.user_id,
        &req.kdf_algorithm,
        inputs.kdf_params_json,
        &inputs.kdf_salt,
        &req.encryption_algorithm,
        &inputs.encrypted_sentinel,
        &inputs.verification_nonce,
    )
    .await?;

    record_server_event(
        &mut tx,
        Some(user.user_id),
        event_type::VAULT_INITIALIZED,
        client_ip,
        json!({
            "vault_id": vault.id,
            "key_version": vault.key_version,
        }),
    )
    .await?;
    tx.commit().await.map_err(map_sqlx_error)?;

    vault_row_to_dto(vault)
}

/// Fetch vault metadata owned strictly by the authenticated Regular User (`GET /api/v1/vault`).
pub async fn get_vault(state: &AppState, user: &AuthenticatedUser) -> Result<VaultDto, AppError> {
    let vault = find_vault_by_user_id(state.db(), user.user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    vault_row_to_dto(vault)
}

/// List bounded opaque encrypted Vault Items owned by the caller (`GET /api/v1/vault/items`).
pub async fn list_vault_items(
    state: &AppState,
    user: &AuthenticatedUser,
    query: VaultItemsQuery,
) -> Result<VaultItemsListResponse, AppError> {
    let (limit, offset) = validate_pagination(
        query.limit,
        query.offset,
        DEFAULT_ITEMS_LIMIT,
        MAX_ITEMS_LIMIT,
    )?;

    if find_vault_by_user_id(state.db(), user.user_id)
        .await?
        .is_none()
    {
        return Err(AppError::NotFound);
    }

    let rows = list_vault_items_by_user(state.db(), user.user_id, limit, offset).await?;
    let items = rows.into_iter().map(vault_item_row_to_dto).collect();

    Ok(VaultItemsListResponse { items })
}

/// Persist a client-encrypted Vault Item with server-derived ownership (`POST /api/v1/vault/items`).
pub async fn create_vault_item(
    state: &AppState,
    client_ip: Option<IpAddr>,
    user: &AuthenticatedUser,
    req: CreateVaultItemRequest,
) -> Result<VaultItemDto, AppError> {
    let item_id = validate_uuid_v4(req.id, "id")?;
    let (ciphertext, nonce, schema_version) =
        validate_item_ciphertext_and_nonce(&req.ciphertext, &req.nonce, req.schema_version)?;

    let mut tx = begin_tx(state.db()).await?;
    let vault = find_vault_by_user_id_for_update(&mut tx, user.user_id)
        .await?
        .ok_or(AppError::NotFound)?;

    let created = repo_create_item(
        &mut tx,
        item_id,
        vault.id,
        user.user_id,
        &ciphertext,
        &nonce,
        schema_version,
    )
    .await?;

    record_server_event(
        &mut tx,
        Some(user.user_id),
        event_type::VAULT_ITEM_CREATED,
        client_ip,
        json!({
            "item_id": created.id,
            "vault_id": created.vault_id,
            "schema_version": created.schema_version,
        }),
    )
    .await?;
    tx.commit().await.map_err(map_sqlx_error)?;

    Ok(vault_item_row_to_dto(created))
}

/// Retrieve one encrypted Vault Item owned strictly by the caller (`GET /api/v1/vault/items/{id}`).
pub async fn get_vault_item(
    state: &AppState,
    user: &AuthenticatedUser,
    item_id: Uuid,
) -> Result<VaultItemDto, AppError> {
    let row = find_vault_item_by_id_and_user(state.db(), item_id, user.user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(vault_item_row_to_dto(row))
}

/// Replace an owned encrypted Vault Item (`PUT /api/v1/vault/items/{id}`).
pub async fn update_vault_item(
    state: &AppState,
    client_ip: Option<IpAddr>,
    user: &AuthenticatedUser,
    item_id: Uuid,
    req: UpdateVaultItemRequest,
) -> Result<VaultItemDto, AppError> {
    let (ciphertext, nonce, schema_version) =
        validate_item_ciphertext_and_nonce(&req.ciphertext, &req.nonce, req.schema_version)?;

    let mut tx = begin_tx(state.db()).await?;
    let updated = repo_update_item(
        &mut tx,
        item_id,
        user.user_id,
        &ciphertext,
        &nonce,
        schema_version,
    )
    .await?
    .ok_or(AppError::NotFound)?;

    record_server_event(
        &mut tx,
        Some(user.user_id),
        event_type::VAULT_ITEM_UPDATED,
        client_ip,
        json!({
            "item_id": updated.id,
            "vault_id": updated.vault_id,
            "schema_version": updated.schema_version,
        }),
    )
    .await?;
    tx.commit().await.map_err(map_sqlx_error)?;

    Ok(vault_item_row_to_dto(updated))
}

/// Delete an owned encrypted Vault Item atomically with audit logging (`DELETE /api/v1/vault/items/{id}`).
pub async fn delete_vault_item(
    state: &AppState,
    client_ip: Option<IpAddr>,
    user: &AuthenticatedUser,
    item_id: Uuid,
) -> Result<(), AppError> {
    let mut tx = begin_tx(state.db()).await?;
    let deleted = repo_delete_item(&mut tx, item_id, user.user_id)
        .await?
        .ok_or(AppError::NotFound)?;

    record_server_event(
        &mut tx,
        Some(user.user_id),
        event_type::VAULT_ITEM_DELETED,
        client_ip,
        json!({
            "item_id": deleted.id,
            "vault_id": deleted.vault_id,
        }),
    )
    .await?;
    tx.commit().await.map_err(map_sqlx_error)?;

    Ok(())
}

/// Atomically re-encrypt all vault items and rotate KDF/sentinel metadata (`PUT /api/v1/vault/re-encrypt`).
pub async fn reencrypt_vault(
    state: &AppState,
    client_ip: Option<IpAddr>,
    user: &AuthenticatedUser,
    req: ReencryptVaultRequest,
) -> Result<VaultDto, AppError> {
    if req.expected_key_version < 1 {
        return Err(AppError::Validation(
            "expected_key_version must be >= 1".to_owned(),
        ));
    }

    let vault_inputs = validate_and_decode_vault_inputs(
        &req.kdf_algorithm,
        &req.kdf_params,
        &req.kdf_salt,
        ENCRYPTION_ALGORITHM_AES_256_GCM,
        &req.encrypted_sentinel,
        &req.verification_nonce,
    )?;

    let mut seen_ids = HashMap::with_capacity(req.items.len());
    let mut validated_items = Vec::with_capacity(req.items.len());
    for item in &req.items {
        if seen_ids.insert(item.id, ()).is_some() {
            return Err(AppError::Conflict(
                "Duplicate item ID in re-encrypt payload".to_owned(),
            ));
        }
        let (ciphertext, nonce, schema_version) =
            validate_item_ciphertext_and_nonce(&item.ciphertext, &item.nonce, item.schema_version)?;
        validated_items.push(ValidatedReencryptItem {
            id: item.id,
            ciphertext,
            nonce,
            schema_version,
        });
    }

    let mut tx = begin_tx(state.db()).await?;
    let vault = find_vault_by_user_id_for_update(&mut tx, user.user_id)
        .await?
        .ok_or(AppError::NotFound)?;

    if vault.key_version != req.expected_key_version {
        return Err(AppError::Conflict(
            "Vault key_version mismatch; reload vault and retry".to_owned(),
        ));
    }

    let db_ids = lock_vault_item_ids_for_update(&mut tx, vault.id, user.user_id).await?;
    let db_set: HashSet<Uuid> = db_ids.into_iter().collect();
    let submitted_set: HashSet<Uuid> = validated_items.iter().map(|i| i.id).collect();

    if db_set != submitted_set {
        return Err(AppError::Conflict(
            "Re-encrypt payload item set does not match stored vault items".to_owned(),
        ));
    }

    for item in &validated_items {
        let updated = update_reencrypted_item(
            &mut tx,
            item.id,
            vault.id,
            user.user_id,
            &item.ciphertext,
            &item.nonce,
            item.schema_version,
        )
        .await?;
        if !updated {
            return Err(AppError::Conflict(
                "Vault item state changed concurrently during re-encryption".to_owned(),
            ));
        }
    }

    let updated_vault = update_vault_reencryption(
        &mut tx,
        vault.id,
        user.user_id,
        &req.kdf_algorithm,
        vault_inputs.kdf_params_json,
        &vault_inputs.kdf_salt,
        ENCRYPTION_ALGORITHM_AES_256_GCM,
        &vault_inputs.encrypted_sentinel,
        &vault_inputs.verification_nonce,
    )
    .await?;

    record_server_event(
        &mut tx,
        Some(user.user_id),
        event_type::VAULT_REENCRYPTED,
        client_ip,
        json!({
            "vault_id": updated_vault.id,
            "previous_key_version": req.expected_key_version,
            "new_key_version": updated_vault.key_version,
            "reencrypted_item_count": validated_items.len(),
        }),
    )
    .await?;
    tx.commit().await.map_err(map_sqlx_error)?;

    vault_row_to_dto(updated_vault)
}
