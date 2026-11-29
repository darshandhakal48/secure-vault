/**
 * Canonical client-side cryptographic configuration constants aligned with
 * `docs/SECURITY_ARCHITECTURE.md`, `docs/API_CONTRACT.md`, `docs/DATABASE_SCHEMA.md`,
 * and ADR-0001.
 */

export const CRYPTO_SPEC_VERSION = 'v1' as const;

export const KDF_ALGORITHM = 'argon2id' as const;
export const KDF_MEMORY_KIB = 65_536;
export const KDF_ITERATIONS = 3;
export const KDF_PARALLELISM = 1;
export const KDF_SALT_BYTE_LENGTH = 16;
export const DERIVED_KEY_BYTE_LENGTH = 32;

export const MIN_KDF_MEMORY_KIB = 65_536;
export const MAX_KDF_MEMORY_KIB = 524_288;
export const MIN_KDF_ITERATIONS = 3;
export const MAX_KDF_ITERATIONS = 20;
export const MIN_KDF_PARALLELISM = 1;
export const MAX_KDF_PARALLELISM = 4;

export const ENCRYPTION_ALGORITHM = 'AES-256-GCM' as const;
export const WEB_CRYPTO_AES_ALGORITHM = 'AES-GCM' as const;
export const AES_KEY_BIT_LENGTH = 256;
export const AES_GCM_NONCE_BYTE_LENGTH = 12;
export const AES_GCM_TAG_BYTE_LENGTH = 16;
export const AES_GCM_TAG_BIT_LENGTH = 128;

export const SENTINEL_PLAINTEXT_BYTE_LENGTH = 32;
export const SENTINEL_CIPHERTEXT_MIN_BYTES = 16;
export const SENTINEL_CIPHERTEXT_MAX_BYTES = 256;
export const SENTINEL_AAD_VERSION = 1;

export const VAULT_ITEM_CIPHERTEXT_MIN_BYTES = 16;
export const VAULT_ITEM_CIPHERTEXT_MAX_BYTES = 16_384;
export const VAULT_ITEM_SCHEMA_VERSION = 1;
export const DEFAULT_VAULT_KEY_VERSION = 1;

export const MASTER_PASSWORD_MIN_BYTES = 1;
export const MASTER_PASSWORD_MAX_BYTES = 1024;

export const DEFAULT_GENERATED_PASSWORD_LENGTH = 16;
export const MIN_GENERATED_PASSWORD_LENGTH = 8;
export const MAX_GENERATED_PASSWORD_LENGTH = 128;

export const SECURITY_HEALTH_MIN_PASSWORD_LENGTH = 12;
export const SECURITY_HEALTH_MIN_ZXCVBN_SCORE = 3;

export const CREDENTIAL_CATEGORIES = ['social', 'work', 'finance', 'shopping', 'other'] as const;

export const APPROVED_KDF_PARAMS = {
  memory_kib: KDF_MEMORY_KIB,
  iterations: KDF_ITERATIONS,
  parallelism: KDF_PARALLELISM,
} as const;
