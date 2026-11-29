import { buildAadBytes } from './aad.ts';
import {
  AES_GCM_NONCE_BYTE_LENGTH,
  AES_GCM_TAG_BIT_LENGTH,
  ENCRYPTION_ALGORITHM,
  SENTINEL_PLAINTEXT_BYTE_LENGTH,
  VAULT_ITEM_SCHEMA_VERSION,
  WEB_CRYPTO_AES_ALGORITHM,
} from './config.ts';
import { CryptoError, isCryptoError } from './errors.ts';
import { createVaultKeyConfig, deriveVaultKeyHandle } from './kdf.ts';
import { deriveVaultKeyInWorker, type KdfWorkerFactory } from './kdf-worker-client.ts';
import {
  clearSensitiveBytes,
  resolveUnlockedCryptoKey,
  toOwnedArrayBuffer,
} from './key-management.ts';
import { encodeBase64, serializeCredentialPayload } from './serialization.ts';
import type {
  EncryptedBlob,
  EncryptedVaultItemPayload,
  EncryptVaultItemInput,
  VaultInitializationMaterial,
  VaultKeyHandle,
} from './types.ts';
import {
  assertCryptoCapabilities,
  assertUuidV4,
  assertValidSchemaVersion,
  assertValidSentinelCiphertextBytes,
  assertValidVaultItemCiphertextBytes,
} from './validation.ts';

/** Generate a fresh 12-byte (96-bit) CSPRNG nonce via `crypto.getRandomValues`. */
export function generateNonceBytes(): Uint8Array {
  assertCryptoCapabilities();
  const nonce = new Uint8Array(AES_GCM_NONCE_BYTE_LENGTH);
  globalThis.crypto.getRandomValues(nonce);
  return nonce;
}

/**
 * Encrypt raw plaintext bytes under an unlocked non-extractable `AES-256-GCM` key handle
 * using a fresh 96-bit CSPRNG nonce and canonical AAD bytes.
 */
export async function aesGcmEncryptBytes(
  keyHandle: VaultKeyHandle,
  plaintext: Uint8Array,
  aadBytes: Uint8Array,
): Promise<{ readonly ciphertext: Uint8Array; readonly nonce: Uint8Array }> {
  assertCryptoCapabilities();
  if (!(plaintext instanceof Uint8Array)) {
    throw new CryptoError('INVALID_INPUT', 'Plaintext must be a Uint8Array');
  }
  if (!(aadBytes instanceof Uint8Array)) {
    throw new CryptoError('INVALID_AAD', 'AAD must be a Uint8Array');
  }

  const cryptoKey = resolveUnlockedCryptoKey(keyHandle);
  const nonce = generateNonceBytes();
  const plaintextCopy = new Uint8Array(plaintext.byteLength);
  plaintextCopy.set(plaintext);

  try {
    const encryptedBuffer = await globalThis.crypto.subtle.encrypt(
      {
        name: WEB_CRYPTO_AES_ALGORITHM,
        iv: toOwnedArrayBuffer(nonce),
        additionalData: toOwnedArrayBuffer(aadBytes),
        tagLength: AES_GCM_TAG_BIT_LENGTH,
      },
      cryptoKey,
      plaintextCopy.buffer,
    );

    return {
      ciphertext: new Uint8Array(encryptedBuffer),
      nonce,
    };
  } catch (err) {
    throw new CryptoError('ENCRYPTION_FAILED', 'AES-256-GCM encryption failed', err);
  } finally {
    clearSensitiveBytes(plaintextCopy);
  }
}

/** Encrypt plaintext bytes and return strict standard Base64 `{ ciphertextBase64, nonceBase64 }`. */
export async function aesGcmEncryptBase64(
  keyHandle: VaultKeyHandle,
  plaintext: Uint8Array,
  aadBytes: Uint8Array,
): Promise<EncryptedBlob> {
  const { ciphertext, nonce } = await aesGcmEncryptBytes(keyHandle, plaintext, aadBytes);
  return {
    ciphertextBase64: encodeBase64(ciphertext),
    nonceBase64: encodeBase64(nonce),
  };
}

/**
 * Generate a 32-byte CSPRNG verification sentinel and encrypt it with
 * `"securevault:v1:sentinel:{user_id}:1"` AAD (`SECURITY_ARCHITECTURE.md` §2.2).
 */
export async function encryptVaultSentinel(
  keyHandle: VaultKeyHandle,
  userId: string,
): Promise<EncryptedBlob> {
  assertCryptoCapabilities();
  const sentinelPlaintext = new Uint8Array(SENTINEL_PLAINTEXT_BYTE_LENGTH);
  globalThis.crypto.getRandomValues(sentinelPlaintext);
  const aadBytes = buildAadBytes({ kind: 'sentinel', userId });

  try {
    const { ciphertext, nonce } = await aesGcmEncryptBytes(keyHandle, sentinelPlaintext, aadBytes);
    assertValidSentinelCiphertextBytes(ciphertext);
    return {
      ciphertextBase64: encodeBase64(ciphertext),
      nonceBase64: encodeBase64(nonce),
    };
  } finally {
    clearSensitiveBytes(sentinelPlaintext);
  }
}

export interface CreateVaultInitializationParams {
  readonly masterPassword: string;
  readonly userId: string;
  readonly keyVersion?: number;
  readonly useWorker?: boolean;
  readonly workerFactory?: KdfWorkerFactory;
}

/**
 * Generate complete Vault Initialization cryptographic metadata and encrypted sentinel
 * along with the in-memory unlocked [`VaultKeyHandle`].
 */
export async function createVaultInitializationMaterial(
  params: CreateVaultInitializationParams,
): Promise<VaultInitializationMaterial> {
  const config = createVaultKeyConfig(params.keyVersion);
  const deriveParams = {
    masterPassword: params.masterPassword,
    kdfAlgorithm: config.kdfAlgorithm,
    kdfParams: config.kdfParams,
    kdfSaltBase64: config.kdfSaltBase64,
    keyVersion: config.keyVersion,
  };

  const keyHandle = params.useWorker
    ? await deriveVaultKeyInWorker(deriveParams, params.workerFactory)
    : await deriveVaultKeyHandle(deriveParams);

  try {
    const sentinel = await encryptVaultSentinel(keyHandle, params.userId);
    return {
      kdf_algorithm: config.kdfAlgorithm,
      kdf_params: config.kdfParams,
      kdf_salt: config.kdfSaltBase64,
      encryption_algorithm: ENCRYPTION_ALGORITHM,
      encrypted_sentinel: sentinel.ciphertextBase64,
      verification_nonce: sentinel.nonceBase64,
      key_version: config.keyVersion,
      keyHandle,
    };
  } catch (err) {
    keyHandle.lock();
    throw isCryptoError(err)
      ? err
      : new CryptoError('ENCRYPTION_FAILED', 'Vault setup failed', err);
  }
}

/**
 * Encrypt a validated `CredentialPayloadV1` into an opaque [`EncryptedVaultItemPayload`]
 * bound via AAD to `(vaultId, itemId, schemaVersion)` with a client-generated UUIDv4 (ADR-0001).
 */
export async function encryptVaultItem(
  input: EncryptVaultItemInput,
): Promise<EncryptedVaultItemPayload> {
  assertCryptoCapabilities();
  const itemId =
    input.itemId !== undefined
      ? assertUuidV4(input.itemId, 'itemId')
      : globalThis.crypto.randomUUID();
  const schemaVersion = assertValidSchemaVersion(input.schemaVersion ?? VAULT_ITEM_SCHEMA_VERSION);
  const aadBytes = buildAadBytes({
    kind: 'item',
    vaultId: input.vaultId,
    itemId,
    schemaVersion,
  });

  const serializedBytes = serializeCredentialPayload(input.credential);
  try {
    const { ciphertext, nonce } = await aesGcmEncryptBytes(
      input.keyHandle,
      serializedBytes,
      aadBytes,
    );
    assertValidVaultItemCiphertextBytes(ciphertext);

    return {
      id: itemId,
      ciphertext: encodeBase64(ciphertext),
      nonce: encodeBase64(nonce),
      schema_version: schemaVersion,
    };
  } finally {
    clearSensitiveBytes(serializedBytes);
  }
}
