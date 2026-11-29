/** Canonical non-sensitive error categories emitted by the client crypto engine. */
export type CryptoErrorCode =
  | 'INVALID_INPUT'
  | 'INVALID_KDF_CONFIG'
  | 'KEY_DERIVATION_FAILED'
  | 'WEB_CRYPTO_UNAVAILABLE'
  | 'VAULT_LOCKED'
  | 'ENCRYPTION_FAILED'
  | 'DECRYPTION_FAILED'
  | 'INVALID_NONCE'
  | 'INVALID_CIPHERTEXT'
  | 'INVALID_AAD'
  | 'INVALID_CREDENTIAL_PAYLOAD'
  | 'UNSUPPORTED_VERSION'
  | 'INVALID_SERIALIZATION'
  | 'PAYLOAD_TOO_LARGE';

/**
 * Typed cryptographic error guaranteed never to contain Master Passwords,
 * derived key material, plaintext credential fields, or internal WASM dumps.
 */
export class CryptoError extends Error {
  public readonly code: CryptoErrorCode;

  public constructor(code: CryptoErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = 'CryptoError';
    this.code = code;
    Object.setPrototypeOf(this, CryptoError.prototype);
  }
}

/** Runtime type guard for [`CryptoError`]. */
export function isCryptoError(error: unknown): error is CryptoError {
  return error instanceof CryptoError;
}

