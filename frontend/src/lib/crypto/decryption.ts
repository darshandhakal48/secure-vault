import { buildAadBytes } from './aad.ts';
import {
  AES_GCM_TAG_BIT_LENGTH,
  AES_GCM_TAG_BYTE_LENGTH,
  SENTINEL_PLAINTEXT_BYTE_LENGTH,
  WEB_CRYPTO_AES_ALGORITHM,
} from './config.ts';
import { CryptoError } from './errors.ts';
import {
  clearSensitiveBytes,
  resolveUnlockedCryptoKey,
  toOwnedArrayBuffer,
} from './key-management.ts';
import {
  decodeBase64Strict,
  deserializeCredentialPayload,
  deserializeVaultItemPayload,
} from './serialization.ts';
import type {
  DecryptedVaultItemResult,
  DecryptVaultItemInput,
  VaultKeyHandle,
  VerifyVaultSentinelInput,
} from './types.ts';
import {
  assertCryptoCapabilities,
  assertCanonicalUuid,
  assertValidEncryptionAlgorithm,
  assertValidNonceBytes,
  assertValidSentinelCiphertextBytes,
} from './validation.ts';

/**
 * Decrypt and authenticate ciphertext bytes under an unlocked `AES-256-GCM` key handle.
 * Rejects any authentication tag, nonce, key, or AAD mismatch uniformly with `DECRYPTION_FAILED`.
 */
export async function aesGcmDecryptBytes(
  keyHandle: VaultKeyHandle,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  aadBytes: Uint8Array,
): Promise<Uint8Array> {
  assertCryptoCapabilities();
  assertValidNonceBytes(nonce);

  if (!(ciphertext instanceof Uint8Array) || ciphertext.byteLength < AES_GCM_TAG_BYTE_LENGTH) {
    throw new CryptoError(
      'INVALID_CIPHERTEXT',
      `Ciphertext must be at least ${AES_GCM_TAG_BYTE_LENGTH} bytes`,
    );
  }
  if (!(aadBytes instanceof Uint8Array)) {
    throw new CryptoError('INVALID_AAD', 'AAD must be a Uint8Array');
  }

  const cryptoKey = resolveUnlockedCryptoKey(keyHandle);

  try {
    const decryptedBuffer = await globalThis.crypto.subtle.decrypt(
      {
        name: WEB_CRYPTO_AES_ALGORITHM,
        iv: toOwnedArrayBuffer(nonce),
        additionalData: toOwnedArrayBuffer(aadBytes),
        tagLength: AES_GCM_TAG_BIT_LENGTH,
      },
      cryptoKey,
      toOwnedArrayBuffer(ciphertext),
    );
    return new Uint8Array(decryptedBuffer);
  } catch (err) {
    throw new CryptoError(
      'DECRYPTION_FAILED',
      'AES-256-GCM decryption failed: authentication tag or key mismatch',
      err,
    );
  }
}

/**
 * Verify a Master Password-derived key against the stored verification sentinel.
 * Returns `false` if decryption authentication fails (wrong Master Password or tampered sentinel);
 * throws structured `CryptoError` only for malformed metadata/locked key/missing capabilities.
 */
export async function verifyVaultSentinel(input: VerifyVaultSentinelInput): Promise<boolean> {
  assertValidEncryptionAlgorithm(input.encryptionAlgorithm);
  const nonceBytes = assertValidNonceBytes(
    decodeBase64Strict(input.verificationNonceBase64, 'verification_nonce'),
  );
  const ciphertextBytes = assertValidSentinelCiphertextBytes(
    decodeBase64Strict(input.encryptedSentinelBase64, 'encrypted_sentinel'),
  );
  const aadBytes = buildAadBytes({ kind: 'sentinel', userId: input.userId });

  try {
    const plaintext = await aesGcmDecryptBytes(
      input.keyHandle,
      ciphertextBytes,
      nonceBytes,
      aadBytes,
    );
    try {
      return plaintext.byteLength === SENTINEL_PLAINTEXT_BYTE_LENGTH;
    } finally {
      clearSensitiveBytes(plaintext);
    }
  } catch (err) {
    if (err instanceof CryptoError && err.code === 'DECRYPTION_FAILED') {
      return false;
    }
    throw err;
  }
}

/** Assert verification sentinel validity, throwing `CryptoError('DECRYPTION_FAILED')` on mismatch. */
export async function assertVaultSentinel(input: VerifyVaultSentinelInput): Promise<void> {
  const valid = await verifyVaultSentinel(input);
  if (!valid) {
    throw new CryptoError('DECRYPTION_FAILED', 'Vault verification sentinel authentication failed');
  }
}

/**
 * Validate, authenticate, and decrypt an opaque Vault Item into a validated `CredentialPayloadV1`
 * bound strictly to `(vaultId, item.id, item.schema_version)`.
 */
export async function decryptVaultItem(
  input: DecryptVaultItemInput,
): Promise<DecryptedVaultItemResult> {
  assertCryptoCapabilities();
  const normalizedVaultId = assertCanonicalUuid(input.vaultId, 'vaultId');
  const { payload, ciphertextBytes, nonceBytes } = deserializeVaultItemPayload(input.item);
  const aadBytes = buildAadBytes({
    kind: 'item',
    vaultId: normalizedVaultId,
    itemId: payload.id,
    schemaVersion: payload.schema_version,
  });

  const plaintext = await aesGcmDecryptBytes(
    input.keyHandle,
    ciphertextBytes,
    nonceBytes,
    aadBytes,
  );
  try {
    const credential = deserializeCredentialPayload(plaintext);
    return {
      id: payload.id,
      schemaVersion: payload.schema_version,
      credential,
    };
  } finally {
    clearSensitiveBytes(plaintext);
  }
}
