import {
  AES_KEY_BIT_LENGTH,
  DERIVED_KEY_BYTE_LENGTH,
  ENCRYPTION_ALGORITHM,
  WEB_CRYPTO_AES_ALGORITHM,
} from './config.ts';
import { CryptoError } from './errors.ts';
import type { VaultKeyHandle } from './types.ts';
import { assertCryptoCapabilities, assertValidKeyVersion } from './validation.ts';

/**
 * Private module-scoped registry binding opaque key handles to non-extractable
 * Web Crypto `CryptoKey` objects without exposing key references on public objects.
 */
const ACTIVE_KEY_REGISTRY = new WeakMap<VaultKeyHandle, CryptoKey>();

/**
 * Copy byte slice into an owned `ArrayBuffer` compatible with Web Crypto `BufferSource`
 * under strict TypeScript `ArrayBufferLike` rules while allowing caller-side zeroing.
 */
export function toOwnedArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Best-effort clear of mutable byte buffers once cryptographic work completes.
 * Note: JavaScript/V8 garbage collection cannot guarantee physical RAM zeroization.
 */
export function clearSensitiveBytes(buffer: Uint8Array | null | undefined): void {
  if (buffer instanceof Uint8Array) {
    buffer.fill(0);
  }
}

/**
 * Import raw 256-bit derived key material as a non-extractable AES-256-GCM `CryptoKey`,
 * clearing both the caller buffer and transient import copy immediately afterward.
 */
export async function importVaultCryptoKey(
  rawKeyBytes: Uint8Array,
  keyVersion: number,
): Promise<VaultKeyHandle> {
  assertCryptoCapabilities();
  const validatedVersion = assertValidKeyVersion(keyVersion);

  if (!(rawKeyBytes instanceof Uint8Array) || rawKeyBytes.byteLength !== DERIVED_KEY_BYTE_LENGTH) {
    throw new CryptoError(
      'KEY_DERIVATION_FAILED',
      `Derived key material must be exactly ${DERIVED_KEY_BYTE_LENGTH} bytes`,
    );
  }

  const keyCopy = new Uint8Array(rawKeyBytes.byteLength);
  keyCopy.set(rawKeyBytes);

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      keyCopy.buffer,
      { name: WEB_CRYPTO_AES_ALGORITHM, length: AES_KEY_BIT_LENGTH },
      false,
      ['encrypt', 'decrypt'],
    );
  } catch (err) {
    throw new CryptoError('KEY_DERIVATION_FAILED', 'Failed to import derived AES-256-GCM key', err);
  } finally {
    clearSensitiveBytes(keyCopy);
    clearSensitiveBytes(rawKeyBytes);
  }

  const handleId = globalThis.crypto.randomUUID();
  const handle: VaultKeyHandle = Object.freeze({
    handleId,
    keyVersion: validatedVersion,
    algorithm: ENCRYPTION_ALGORITHM,
    isUnlocked: () => ACTIVE_KEY_REGISTRY.has(handle),
    lock: () => {
      ACTIVE_KEY_REGISTRY.delete(handle);
    },
  });

  ACTIVE_KEY_REGISTRY.set(handle, cryptoKey);
  return handle;
}

/**
 * Resolve the non-extractable `CryptoKey` for an active handle, failing closed if locked.
 * Intentionally omitted from public barrel exports (`index.ts`).
 */
export function resolveUnlockedCryptoKey(handle: VaultKeyHandle | null | undefined): CryptoKey {
  if (handle === null || handle === undefined || typeof handle !== 'object') {
    throw new CryptoError('VAULT_LOCKED', 'A valid unlocked vault key handle is required');
  }

  const cryptoKey = ACTIVE_KEY_REGISTRY.get(handle);
  if (cryptoKey === undefined) {
    throw new CryptoError('VAULT_LOCKED', 'Vault is locked or key material has been cleared');
  }

  return cryptoKey;
}

