//! Shared input normalization and validation helpers for auth, vault crypto metadata, and pagination.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use uuid::{Uuid, Version};

use crate::config::{MAX_ACCOUNT_PASSWORD_LEN, MIN_ACCOUNT_PASSWORD_LEN};
use crate::errors::AppError;

pub const KDF_ALGORITHM_ARGON2ID: &str = "argon2id";
pub const ENCRYPTION_ALGORITHM_AES_256_GCM: &str = "AES-256-GCM";
pub const MIN_KDF_MEMORY_KIB: i32 = 65_536;
pub const MAX_KDF_MEMORY_KIB: i32 = 524_288;
pub const MIN_KDF_ITERATIONS: i32 = 3;
pub const MAX_KDF_ITERATIONS: i32 = 20;
pub const MIN_KDF_PARALLELISM: i32 = 1;
pub const MAX_KDF_PARALLELISM: i32 = 4;

pub const KDF_SALT_BYTE_LEN: usize = 16;
pub const AES_GCM_NONCE_BYTE_LEN: usize = 12;
pub const SENTINEL_MIN_BYTE_LEN: usize = 16;
pub const SENTINEL_MAX_BYTE_LEN: usize = 256;
pub const VAULT_ITEM_CIPHERTEXT_MIN_BYTE_LEN: usize = 16;
pub const VAULT_ITEM_CIPHERTEXT_MAX_BYTE_LEN: usize = 16_384;
pub const VAULT_ITEM_SCHEMA_VERSION: i32 = 1;

/// Normalize and validate an account email address against database constraints (`3..=254` chars).
pub fn normalize_and_validate_email(raw: &str) -> Result<String, &'static str> {
    let normalized = raw.trim().to_lowercase();
    let len = normalized.chars().count();
    let has_valid_domain = normalized.split_once('@').is_some_and(|(_, domain)| {
        domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
    });

    if !(3..=254).contains(&len)
        || !has_valid_domain
        || !validator::ValidateEmail::validate_email(&normalized)
    {
        return Err("Invalid email address");
    }
    Ok(normalized)
}

/// Validate an Account Password against length bounds (`12..=128`) without altering whitespace.
pub fn validate_account_password(raw: &str) -> Result<(), &'static str> {
    let len = raw.chars().count();
    if !(MIN_ACCOUNT_PASSWORD_LEN..=MAX_ACCOUNT_PASSWORD_LEN).contains(&len)
        || raw.trim().is_empty()
    {
        return Err("Password must be between 12 and 128 non-whitespace characters");
    }
    Ok(())
}

/// Strictly decode standard RFC 4648 Base64 and verify exact decoded byte length.
pub fn decode_base64_exact(
    encoded: &str,
    field_name: &str,
    expected_bytes: usize,
) -> Result<Vec<u8>, AppError> {
    decode_base64_bounded(encoded, field_name, expected_bytes, expected_bytes)
}

/// Strictly decode standard RFC 4648 Base64 and verify decoded byte length falls inside `[min_bytes, max_bytes]`.
pub fn decode_base64_bounded(
    encoded: &str,
    field_name: &str,
    min_bytes: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, AppError> {
    let max_b64_chars = max_bytes.div_ceil(3).saturating_mul(4);
    if encoded.is_empty() || encoded.len() > max_b64_chars {
        return Err(AppError::Validation(format!(
            "{field_name} Base64 length is out of allowed bounds"
        )));
    }

    let decoded = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| AppError::Validation(format!("{field_name} must be valid standard Base64")))?;

    if decoded.len() < min_bytes || decoded.len() > max_bytes {
        return Err(AppError::Validation(format!(
            "{field_name} decoded byte length must be between {min_bytes} and {max_bytes} bytes"
        )));
    }

    Ok(decoded)
}

/// Encode opaque bytes into strict standard Base64.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Validate that a client-supplied item UUID is strictly UUIDv4 (ADR-0001).
pub fn validate_uuid_v4(id: Uuid, field_name: &str) -> Result<Uuid, AppError> {
    if id.get_version() != Some(Version::Random) {
        return Err(AppError::Validation(format!(
            "{field_name} must be a valid UUIDv4"
        )));
    }
    Ok(id)
}

/// Validate vault KDF algorithm, Argon2id parameters, and encryption algorithm identifiers.
pub fn validate_vault_crypto_metadata(
    kdf_algorithm: &str,
    memory_kib: i32,
    iterations: i32,
    parallelism: i32,
    encryption_algorithm: &str,
) -> Result<(), AppError> {
    if kdf_algorithm != KDF_ALGORITHM_ARGON2ID {
        return Err(AppError::Validation(
            "Unsupported kdf_algorithm (expected `argon2id`)".to_owned(),
        ));
    }

    if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&memory_kib) {
        return Err(AppError::Validation(format!(
            "kdf_params.memory_kib must be between {MIN_KDF_MEMORY_KIB} and {MAX_KDF_MEMORY_KIB}"
        )));
    }

    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
        return Err(AppError::Validation(format!(
            "kdf_params.iterations must be between {MIN_KDF_ITERATIONS} and {MAX_KDF_ITERATIONS}"
        )));
    }

    if !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&parallelism) {
        return Err(AppError::Validation(format!(
            "kdf_params.parallelism must be between {MIN_KDF_PARALLELISM} and {MAX_KDF_PARALLELISM}"
        )));
    }

    if encryption_algorithm != ENCRYPTION_ALGORITHM_AES_256_GCM {
        return Err(AppError::Validation(
            "Unsupported encryption_algorithm (expected `AES-256-GCM`)".to_owned(),
        ));
    }

    Ok(())
}

/// Validate supported encrypted payload `schema_version` (`1` only).
pub fn validate_schema_version(schema_version: i32) -> Result<i32, AppError> {
    if schema_version != VAULT_ITEM_SCHEMA_VERSION {
        return Err(AppError::Validation(format!(
            "Unsupported schema_version (expected {VAULT_ITEM_SCHEMA_VERSION})"
        )));
    }
    Ok(schema_version)
}

/// Resolve and bound `(limit, offset)` pagination query parameters against safe bounds.
pub fn validate_pagination(
    limit: Option<i64>,
    offset: Option<i64>,
    default_limit: i64,
    max_limit: i64,
) -> Result<(i64, i64), AppError> {
    let resolved_limit = limit.unwrap_or(default_limit);
    let resolved_offset = offset.unwrap_or(0);

    if !(1..=max_limit).contains(&resolved_limit) {
        return Err(AppError::Validation(format!(
            "limit must be between 1 and {max_limit}"
        )));
    }
    if resolved_offset < 0 {
        return Err(AppError::Validation(
            "offset must be greater than or equal to 0".to_owned(),
        ));
    }

    Ok((resolved_limit, resolved_offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_email_and_rejects_malformed_or_oversized() {
        assert_eq!(
            normalize_and_validate_email("  Alice@Example.COM "),
            Ok("alice@example.com".to_owned())
        );
        assert!(normalize_and_validate_email("not-an-email").is_err());
        assert!(normalize_and_validate_email("a@b").is_err());
        let long = format!("{}@example.com", "a".repeat(250));
        assert!(normalize_and_validate_email(&long).is_err());
    }

    #[test]
    fn validates_account_password_bounds_without_trimming() {
        assert!(validate_account_password("short12345!").is_err());
        assert!(validate_account_password("            ").is_err());
        assert!(validate_account_password(&"a".repeat(129)).is_err());
        assert!(validate_account_password("ValidPass123!").is_ok());
        assert!(validate_account_password(" ValidPass123").is_ok());
    }

    #[test]
    fn validates_strict_base64_and_byte_bounds() {
        let raw_16 = vec![0x42_u8; 16];
        let b64 = encode_base64(&raw_16);
        assert_eq!(
            decode_base64_exact(&b64, "kdf_salt", 16).expect("valid 16B base64"),
            raw_16
        );

        assert!(decode_base64_exact("AAAA==", "kdf_salt", 3).is_err());
        assert!(decode_base64_exact("AA_B", "kdf_salt", 3).is_err());
        assert!(decode_base64_exact(&encode_base64(&[1_u8; 15]), "kdf_salt", 16).is_err());
        assert!(
            decode_base64_bounded(&encode_base64(&[1_u8; 15]), "ciphertext", 16, 16_384).is_err()
        );
    }

    #[test]
    fn validates_uuid_v4_kdf_bounds_schema_and_pagination() {
        assert!(validate_uuid_v4(Uuid::new_v4(), "id").is_ok());
        assert!(validate_uuid_v4(Uuid::nil(), "id").is_err());

        assert!(validate_vault_crypto_metadata("argon2id", 65_536, 3, 1, "AES-256-GCM").is_ok());
        assert!(validate_vault_crypto_metadata("pbkdf2", 65_536, 3, 1, "AES-256-GCM").is_err());
        assert!(validate_vault_crypto_metadata("argon2id", 1024, 3, 1, "AES-256-GCM").is_err());
        assert!(validate_vault_crypto_metadata("argon2id", 65_536, 2, 1, "AES-256-GCM").is_err());
        assert!(validate_vault_crypto_metadata("argon2id", 65_536, 3, 1, "AES-128-CBC").is_err());

        assert_eq!(validate_schema_version(1).expect("v1"), 1);
        assert!(validate_schema_version(2).is_err());

        assert_eq!(
            validate_pagination(None, None, 50, 100).expect("defaults"),
            (50, 0)
        );
        assert!(validate_pagination(Some(0), None, 50, 100).is_err());
        assert!(validate_pagination(Some(101), None, 50, 100).is_err());
        assert!(validate_pagination(Some(10), Some(-1), 50, 100).is_err());
    }
}
