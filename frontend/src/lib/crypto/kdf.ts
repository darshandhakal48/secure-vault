import { argon2id } from 'hash-wasm';

import {
  APPROVED_KDF_PARAMS,
  DEFAULT_VAULT_KEY_VERSION,
  DERIVED_KEY_BYTE_LENGTH,
  KDF_ALGORITHM,
  KDF_SALT_BYTE_LENGTH,
} from './config.ts';
import { CryptoError, isCryptoError } from './errors.ts';
import { clearSensitiveBytes, importVaultCryptoKey } from './key-management.ts';
import { decodeBase64Strict, encodeBase64, encodeUtf8 } from './serialization.ts';
import type { KdfParams, VaultKeyConfig, VaultKeyHandle } from './types.ts';
import {
  assertCryptoCapabilities,
  assertValidKdfAlgorithm,
  assertValidKdfParams,
  assertValidKeyVersion,
  assertValidMasterPassword,
  assertValidSaltBytes,
} from './validation.ts';

/** Generate a fresh 16-byte CSPRNG salt (`crypto.getRandomValues`). */
export function generateSaltBytes(): Uint8Array {
  assertCryptoCapabilities();
  const salt = new Uint8Array(KDF_SALT_BYTE_LENGTH);
  globalThis.crypto.getRandomValues(salt);
  return salt;
}

/** Generate a fresh strict standard Base64-encoded 16-byte KDF salt. */
export function generateSaltBase64(): string {
  return encodeBase64(generateSaltBytes());
}

/**
 * Construct an approved v1 KDF configuration using `argon2id` (`64 MiB`, `t=3`, `p=1`)
 * and a freshly generated 16-byte CSPRNG salt.
 */
export function createVaultKeyConfig(keyVersion = DEFAULT_VAULT_KEY_VERSION): VaultKeyConfig {
  return {
    kdfAlgorithm: KDF_ALGORITHM,
    kdfParams: { ...APPROVED_KDF_PARAMS },
    kdfSaltBase64: generateSaltBase64(),
    keyVersion: assertValidKeyVersion(keyVersion),
  };
}

/**
 * Execute Argon2id key derivation using `hash-wasm` (`argon2id`) returning transient 32-byte key material.
 * Callers must pass returned bytes straight to `importVaultCryptoKey` or clear with `clearSensitiveBytes`.
 */
export async function deriveRawKeyBytes(
  masterPassword: string,
  saltBytes: Uint8Array,
  kdfParams: KdfParams = APPROVED_KDF_PARAMS,
): Promise<Uint8Array> {
  assertCryptoCapabilities();
  const validPassword = assertValidMasterPassword(masterPassword);
  const validSalt = assertValidSaltBytes(saltBytes);
  const validParams = assertValidKdfParams(kdfParams);

  const passwordBytes = encodeUtf8(validPassword);
  try {
    const derived = await argon2id({
      password: passwordBytes,
      salt: validSalt,
      memorySize: validParams.memory_kib,
      iterations: validParams.iterations,
      parallelism: validParams.parallelism,
      hashLength: DERIVED_KEY_BYTE_LENGTH,
      outputType: 'binary',
    });

    if (!(derived instanceof Uint8Array) || derived.byteLength !== DERIVED_KEY_BYTE_LENGTH) {
      throw new CryptoError(
        'KEY_DERIVATION_FAILED',
        'Argon2id returned unexpected derived key byte length',
      );
    }

    return derived;
  } catch (err) {
    if (isCryptoError(err)) {
      throw err;
    }
    throw new CryptoError('KEY_DERIVATION_FAILED', 'Argon2id key derivation failed', err);
  } finally {
    clearSensitiveBytes(passwordBytes);
  }
}

export interface DeriveVaultKeyParams {
  readonly masterPassword: string;
  readonly kdfSaltBase64: string;
  readonly kdfAlgorithm?: string;
  readonly kdfParams?: KdfParams;
  readonly keyVersion?: number;
}

/**
 * Derive an in-memory non-extractable AES-256-GCM [`VaultKeyHandle`] from a Master Password
 * and validated vault KDF metadata. Zeroes transient key bytes immediately upon import.
 */
export async function deriveVaultKeyHandle(params: DeriveVaultKeyParams): Promise<VaultKeyHandle> {
  assertCryptoCapabilities();
  assertValidKdfAlgorithm(params.kdfAlgorithm ?? KDF_ALGORITHM);
  const validParams = assertValidKdfParams(params.kdfParams ?? APPROVED_KDF_PARAMS);
  const validVersion = assertValidKeyVersion(params.keyVersion ?? DEFAULT_VAULT_KEY_VERSION);
  const saltBytes = assertValidSaltBytes(decodeBase64Strict(params.kdfSaltBase64, 'kdf_salt'));

  const rawKeyBytes = await deriveRawKeyBytes(params.masterPassword, saltBytes, validParams);
  return importVaultCryptoKey(rawKeyBytes, validVersion);
}
