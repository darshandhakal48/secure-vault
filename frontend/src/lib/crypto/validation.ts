import {
  AES_GCM_NONCE_BYTE_LENGTH,
  CREDENTIAL_CATEGORIES,
  ENCRYPTION_ALGORITHM,
  KDF_ALGORITHM,
  KDF_SALT_BYTE_LENGTH,
  MASTER_PASSWORD_MAX_BYTES,
  MASTER_PASSWORD_MIN_BYTES,
  MAX_KDF_ITERATIONS,
  MAX_KDF_MEMORY_KIB,
  MAX_KDF_PARALLELISM,
  MIN_KDF_ITERATIONS,
  MIN_KDF_MEMORY_KIB,
  MIN_KDF_PARALLELISM,
  SENTINEL_AAD_VERSION,
  SENTINEL_CIPHERTEXT_MAX_BYTES,
  SENTINEL_CIPHERTEXT_MIN_BYTES,
  VAULT_ITEM_CIPHERTEXT_MAX_BYTES,
  VAULT_ITEM_CIPHERTEXT_MIN_BYTES,
  VAULT_ITEM_SCHEMA_VERSION,
} from './config.ts';
import { CryptoError } from './errors.ts';
import type {
  CredentialCategory,
  CredentialPayloadV1,
  CryptoCapabilityStatus,
  KdfParams,
  VaultKeyConfig,
} from './types.ts';

const UUID_CANONICAL_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CATEGORY_SET: ReadonlySet<string> = new Set(CREDENTIAL_CATEGORIES);

/** Verify runtime Web Crypto (`subtle.importKey`/`encrypt`/`decrypt`, `getRandomValues`) and WASM availability. */
export function checkCryptoCapabilities(): CryptoCapabilityStatus {
  const missing: string[] = [];

  if (typeof globalThis.crypto === 'undefined') {
    missing.push('crypto');
  } else {
    if (typeof globalThis.crypto.getRandomValues !== 'function') {
      missing.push('crypto.getRandomValues');
    }
    if (typeof globalThis.crypto.randomUUID !== 'function') {
      missing.push('crypto.randomUUID');
    }
    if (typeof globalThis.crypto.subtle === 'undefined') {
      missing.push('crypto.subtle');
    } else {
      for (const method of ['importKey', 'encrypt', 'decrypt'] as const) {
        if (typeof globalThis.crypto.subtle[method] !== 'function') {
          missing.push(`crypto.subtle.${method}`);
        }
      }
    }
  }

  if (typeof WebAssembly === 'undefined' || typeof WebAssembly.instantiate !== 'function') {
    missing.push('WebAssembly');
  }

  return {
    supported: missing.length === 0,
    missingCapabilities: missing,
  };
}

/** Fail closed unless required browser cryptographic APIs are available. */
export function assertCryptoCapabilities(): void {
  const status = checkCryptoCapabilities();
  if (!status.supported) {
    throw new CryptoError(
      'WEB_CRYPTO_UNAVAILABLE',
      `Required browser cryptography capabilities are unavailable: ${status.missingCapabilities.join(', ')}`,
    );
  }
}

/** Validate a canonical 36-character UUID and return its normalized lowercase representation. */
export function assertCanonicalUuid(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || !UUID_CANONICAL_RE.test(value)) {
    throw new CryptoError('INVALID_AAD', `${fieldName} must be a valid canonical UUID`);
  }
  return value.toLowerCase();
}

/** Validate a canonical client-generated UUIDv4 (ADR-0001) and return lowercase representation. */
export function assertUuidV4(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || !UUID_V4_RE.test(value)) {
    throw new CryptoError('INVALID_AAD', `${fieldName} must be a valid UUIDv4`);
  }
  return value.toLowerCase();
}

/** Validate Master Password input presence and UTF-8 byte bounds without altering whitespace. */
export function assertValidMasterPassword(masterPassword: unknown): string {
  if (typeof masterPassword !== 'string') {
    throw new CryptoError('INVALID_INPUT', 'Master Password must be a string');
  }

  if (masterPassword.trim().length === 0) {
    throw new CryptoError('INVALID_INPUT', 'Master Password cannot be empty or whitespace only');
  }

  const byteLen = new TextEncoder().encode(masterPassword).byteLength;
  if (byteLen < MASTER_PASSWORD_MIN_BYTES || byteLen > MASTER_PASSWORD_MAX_BYTES) {
    throw new CryptoError(
      'INVALID_INPUT',
      `Master Password must be between ${MASTER_PASSWORD_MIN_BYTES} and ${MASTER_PASSWORD_MAX_BYTES} UTF-8 bytes`,
    );
  }

  return masterPassword;
}

/** Validate client Argon2id parameters against approved security floor and DoS ceiling. */
export function assertValidKdfParams(params: unknown): KdfParams {
  if (typeof params !== 'object' || params === null) {
    throw new CryptoError('INVALID_KDF_CONFIG', 'KDF parameters must be a valid object');
  }

  const candidate = params as Record<string, unknown>;
  const memoryKib = candidate['memory_kib'];
  const iterations = candidate['iterations'];
  const parallelism = candidate['parallelism'];

  if (
    typeof memoryKib !== 'number' ||
    !Number.isSafeInteger(memoryKib) ||
    memoryKib < MIN_KDF_MEMORY_KIB ||
    memoryKib > MAX_KDF_MEMORY_KIB
  ) {
    throw new CryptoError(
      'INVALID_KDF_CONFIG',
      `KDF memory_kib must be an integer between ${MIN_KDF_MEMORY_KIB} and ${MAX_KDF_MEMORY_KIB}`,
    );
  }

  if (
    typeof iterations !== 'number' ||
    !Number.isSafeInteger(iterations) ||
    iterations < MIN_KDF_ITERATIONS ||
    iterations > MAX_KDF_ITERATIONS
  ) {
    throw new CryptoError(
      'INVALID_KDF_CONFIG',
      `KDF iterations must be an integer between ${MIN_KDF_ITERATIONS} and ${MAX_KDF_ITERATIONS}`,
    );
  }

  if (
    typeof parallelism !== 'number' ||
    !Number.isSafeInteger(parallelism) ||
    parallelism < MIN_KDF_PARALLELISM ||
    parallelism > MAX_KDF_PARALLELISM
  ) {
    throw new CryptoError(
      'INVALID_KDF_CONFIG',
      `KDF parallelism must be an integer between ${MIN_KDF_PARALLELISM} and ${MAX_KDF_PARALLELISM}`,
    );
  }

  return {
    memory_kib: memoryKib,
    iterations,
    parallelism,
  };
}

/** Validate vault key version metadata (`integer >= 1`). */
export function assertValidKeyVersion(keyVersion: unknown): number {
  if (typeof keyVersion !== 'number' || !Number.isSafeInteger(keyVersion) || keyVersion < 1) {
    throw new CryptoError('UNSUPPORTED_VERSION', 'Vault key_version must be an integer >= 1');
  }
  return keyVersion;
}

/** Validate vault item payload schema version (`1` only in v1). */
export function assertValidSchemaVersion(schemaVersion: unknown): number {
  if (schemaVersion !== VAULT_ITEM_SCHEMA_VERSION) {
    throw new CryptoError(
      'UNSUPPORTED_VERSION',
      `Unsupported vault item schema_version (expected ${VAULT_ITEM_SCHEMA_VERSION})`,
    );
  }
  return VAULT_ITEM_SCHEMA_VERSION;
}

/** Validate sentinel AAD schema version (`1` only in v1). */
export function assertValidSentinelVersion(version: unknown): number {
  if (version !== SENTINEL_AAD_VERSION) {
    throw new CryptoError(
      'UNSUPPORTED_VERSION',
      `Unsupported sentinel AAD version (expected ${SENTINEL_AAD_VERSION})`,
    );
  }
  return SENTINEL_AAD_VERSION;
}

/** Validate declared KDF algorithm identifier (`argon2id`). */
export function assertValidKdfAlgorithm(algorithm: unknown): typeof KDF_ALGORITHM {
  if (algorithm !== KDF_ALGORITHM) {
    throw new CryptoError(
      'INVALID_KDF_CONFIG',
      `Unsupported KDF algorithm (expected ${KDF_ALGORITHM})`,
    );
  }
  return KDF_ALGORITHM;
}

/** Validate declared vault encryption algorithm (`AES-256-GCM`). */
export function assertValidEncryptionAlgorithm(algorithm: unknown): typeof ENCRYPTION_ALGORITHM {
  if (algorithm !== ENCRYPTION_ALGORITHM) {
    throw new CryptoError(
      'INVALID_INPUT',
      `Unsupported encryption algorithm (expected ${ENCRYPTION_ALGORITHM})`,
    );
  }
  return ENCRYPTION_ALGORITHM;
}

/** Validate decoded KDF salt byte length (`16` bytes). */
export function assertValidSaltBytes(salt: Uint8Array): Uint8Array {
  if (!(salt instanceof Uint8Array) || salt.byteLength !== KDF_SALT_BYTE_LENGTH) {
    throw new CryptoError(
      'INVALID_KDF_CONFIG',
      `KDF salt must be exactly ${KDF_SALT_BYTE_LENGTH} bytes`,
    );
  }
  return salt;
}

/** Validate decoded AES-GCM nonce length (`12` bytes). */
export function assertValidNonceBytes(nonce: Uint8Array): Uint8Array {
  if (!(nonce instanceof Uint8Array) || nonce.byteLength !== AES_GCM_NONCE_BYTE_LENGTH) {
    throw new CryptoError(
      'INVALID_NONCE',
      `AES-GCM nonce must be exactly ${AES_GCM_NONCE_BYTE_LENGTH} bytes`,
    );
  }
  return nonce;
}

/** Validate AES-GCM vault item ciphertext bounds (`16..=16384` bytes). */
export function assertValidVaultItemCiphertextBytes(ciphertext: Uint8Array): Uint8Array {
  if (
    !(ciphertext instanceof Uint8Array) ||
    ciphertext.byteLength < VAULT_ITEM_CIPHERTEXT_MIN_BYTES
  ) {
    throw new CryptoError(
      'INVALID_CIPHERTEXT',
      `Vault item ciphertext must be at least ${VAULT_ITEM_CIPHERTEXT_MIN_BYTES} bytes`,
    );
  }
  if (ciphertext.byteLength > VAULT_ITEM_CIPHERTEXT_MAX_BYTES) {
    throw new CryptoError(
      'PAYLOAD_TOO_LARGE',
      `Vault item ciphertext exceeds ${VAULT_ITEM_CIPHERTEXT_MAX_BYTES} byte limit`,
    );
  }
  return ciphertext;
}

/** Validate AES-GCM encrypted sentinel ciphertext bounds (`16..=256` bytes). */
export function assertValidSentinelCiphertextBytes(ciphertext: Uint8Array): Uint8Array {
  if (
    !(ciphertext instanceof Uint8Array) ||
    ciphertext.byteLength < SENTINEL_CIPHERTEXT_MIN_BYTES ||
    ciphertext.byteLength > SENTINEL_CIPHERTEXT_MAX_BYTES
  ) {
    throw new CryptoError(
      'INVALID_CIPHERTEXT',
      `Encrypted sentinel must be between ${SENTINEL_CIPHERTEXT_MIN_BYTES} and ${SENTINEL_CIPHERTEXT_MAX_BYTES} bytes`,
    );
  }
  return ciphertext;
}

/** Validate complete vault key configuration shape before KDF execution. */
export function assertValidVaultKeyConfig(
  config: unknown,
  decodeSalt: (base64: string) => Uint8Array,
): { readonly config: VaultKeyConfig; readonly saltBytes: Uint8Array } {
  if (typeof config !== 'object' || config === null) {
    throw new CryptoError('INVALID_KDF_CONFIG', 'Vault key configuration must be an object');
  }

  const candidate = config as Record<string, unknown>;
  const kdfAlgorithm = assertValidKdfAlgorithm(candidate['kdfAlgorithm']);
  const kdfParams = assertValidKdfParams(candidate['kdfParams']);
  const keyVersion = assertValidKeyVersion(candidate['keyVersion']);

  const rawSalt = candidate['kdfSaltBase64'];
  if (typeof rawSalt !== 'string' || rawSalt.length === 0) {
    throw new CryptoError('INVALID_KDF_CONFIG', 'kdfSaltBase64 must be a non-empty string');
  }

  const saltBytes = assertValidSaltBytes(decodeSalt(rawSalt));

  return {
    config: {
      kdfAlgorithm,
      kdfParams,
      kdfSaltBase64: rawSalt,
      keyVersion,
    },
    saltBytes,
  };
}

/** Runtime-validate a decrypted or caller-supplied Credential payload (`schema_version = 1`). */
export function assertValidCredentialPayload(input: unknown): CredentialPayloadV1 {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    throw new CryptoError('INVALID_CREDENTIAL_PAYLOAD', 'Credential payload must be a JSON object');
  }

  const obj = input as Record<string, unknown>;
  const serviceName = obj['serviceName'];
  const websiteUrl = obj['websiteUrl'];
  const username = obj['username'];
  const password = obj['password'];
  const category = obj['category'];
  const notes = obj['notes'];
  const tags = obj['tags'];

  if (typeof serviceName !== 'string' || serviceName.trim().length === 0) {
    throw new CryptoError(
      'INVALID_CREDENTIAL_PAYLOAD',
      'Credential serviceName must be a non-empty string',
    );
  }
  if (typeof websiteUrl !== 'string') {
    throw new CryptoError('INVALID_CREDENTIAL_PAYLOAD', 'Credential websiteUrl must be a string');
  }
  if (typeof username !== 'string') {
    throw new CryptoError('INVALID_CREDENTIAL_PAYLOAD', 'Credential username must be a string');
  }
  if (typeof password !== 'string') {
    throw new CryptoError('INVALID_CREDENTIAL_PAYLOAD', 'Credential password must be a string');
  }
  if (typeof category !== 'string' || !CATEGORY_SET.has(category)) {
    throw new CryptoError(
      'INVALID_CREDENTIAL_PAYLOAD',
      `Credential category must be one of: ${CREDENTIAL_CATEGORIES.join(', ')}`,
    );
  }

  let validatedNotes: string | undefined;
  if (notes !== undefined) {
    if (typeof notes !== 'string') {
      throw new CryptoError('INVALID_CREDENTIAL_PAYLOAD', 'Credential notes must be a string');
    }
    validatedNotes = notes;
  }

  let validatedTags: string[] | undefined;
  if (tags !== undefined) {
    if (!Array.isArray(tags)) {
      throw new CryptoError(
        'INVALID_CREDENTIAL_PAYLOAD',
        'Credential tags must be an array of strings',
      );
    }
    const cleanTags: string[] = [];
    for (const tag of tags) {
      if (typeof tag !== 'string') {
        throw new CryptoError(
          'INVALID_CREDENTIAL_PAYLOAD',
          'Credential tags must be an array of strings',
        );
      }
      cleanTags.push(tag);
    }
    validatedTags = cleanTags;
  }

  return {
    serviceName,
    websiteUrl,
    username,
    password,
    category: category as CredentialCategory,
    ...(validatedNotes !== undefined ? { notes: validatedNotes } : {}),
    ...(validatedTags !== undefined ? { tags: validatedTags } : {}),
  };
}
