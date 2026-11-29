import { CryptoError } from './errors.ts';
import type { CredentialPayloadV1, EncryptedVaultItemPayload } from './types.ts';
import {
  assertUuidV4,
  assertValidCredentialPayload,
  assertValidNonceBytes,
  assertValidSchemaVersion,
  assertValidVaultItemCiphertextBytes,
} from './validation.ts';

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_DECODE_TABLE = (() => {
  const table = new Int16Array(256).fill(-1);
  for (let i = 0; i < BASE64_ALPHABET.length; i += 1) {
    table[BASE64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

/** Encode arbitrary bytes into strict RFC 4648 standard Base64 with `=` padding. */
export function encodeBase64(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new CryptoError('INVALID_SERIALIZATION', 'Expected Uint8Array for Base64 encoding');
  }
  if (bytes.byteLength === 0) {
    return '';
  }

  const parts: string[] = [];
  for (let i = 0; i < bytes.byteLength; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];

    const c0 = b0 >> 2;
    const c1 = ((b0 & 0x03) << 4) | ((b1 ?? 0) >> 4);
    parts.push(BASE64_ALPHABET[c0] ?? '', BASE64_ALPHABET[c1] ?? '');

    if (b1 === undefined) {
      parts.push('==');
    } else if (b2 === undefined) {
      const c2 = (b1 & 0x0f) << 2;
      parts.push(BASE64_ALPHABET[c2] ?? '', '=');
    } else {
      const c2 = ((b1 & 0x0f) << 2) | (b2 >> 6);
      const c3 = b2 & 0x3f;
      parts.push(BASE64_ALPHABET[c2] ?? '', BASE64_ALPHABET[c3] ?? '');
    }
  }

  return parts.join('');
}

/**
 * Strictly decode RFC 4648 standard Base64.
 * Rejects URL-safe variants, whitespace, missing/invalid padding, and non-zero pad bits.
 */
export function decodeBase64Strict(encoded: unknown, fieldName = 'base64'): Uint8Array {
  if (typeof encoded !== 'string') {
    throw new CryptoError('INVALID_SERIALIZATION', `${fieldName} must be a Base64 string`);
  }
  if (encoded.length === 0) {
    return new Uint8Array(0);
  }
  if (encoded.length % 4 !== 0) {
    throw new CryptoError(
      'INVALID_SERIALIZATION',
      `${fieldName} has invalid Base64 length (must be a multiple of 4)`,
    );
  }

  const padding = encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0;
  const outLength = (encoded.length / 4) * 3 - padding;
  const output = new Uint8Array(outLength);

  let outOffset = 0;
  for (let i = 0; i < encoded.length; i += 4) {
    const isFinalBlock = i + 4 === encoded.length;
    const c0 = lookupBase64Code(encoded.charCodeAt(i), fieldName);
    const c1 = lookupBase64Code(encoded.charCodeAt(i + 1), fieldName);

    const ch2 = encoded.charAt(i + 2);
    const ch3 = encoded.charAt(i + 3);

    if (ch2 === '=') {
      if (!isFinalBlock || ch3 !== '=') {
        throw new CryptoError(
          'INVALID_SERIALIZATION',
          `${fieldName} contains misplaced Base64 padding`,
        );
      }
      if ((c1 & 0x0f) !== 0) {
        throw new CryptoError(
          'INVALID_SERIALIZATION',
          `${fieldName} contains non-canonical Base64 padding bits`,
        );
      }
      output[outOffset] = (c0 << 2) | (c1 >> 4);
      outOffset += 1;
      continue;
    }

    const c2 = lookupBase64Code(encoded.charCodeAt(i + 2), fieldName);

    if (ch3 === '=') {
      if (!isFinalBlock) {
        throw new CryptoError(
          'INVALID_SERIALIZATION',
          `${fieldName} contains misplaced Base64 padding`,
        );
      }
      if ((c2 & 0x03) !== 0) {
        throw new CryptoError(
          'INVALID_SERIALIZATION',
          `${fieldName} contains non-canonical Base64 padding bits`,
        );
      }
      output[outOffset] = (c0 << 2) | (c1 >> 4);
      output[outOffset + 1] = ((c1 & 0x0f) << 4) | (c2 >> 2);
      outOffset += 2;
      continue;
    }

    const c3 = lookupBase64Code(encoded.charCodeAt(i + 3), fieldName);
    output[outOffset] = (c0 << 2) | (c1 >> 4);
    output[outOffset + 1] = ((c1 & 0x0f) << 4) | (c2 >> 2);
    output[outOffset + 2] = ((c2 & 0x03) << 6) | c3;
    outOffset += 3;
  }

  return output;
}

function lookupBase64Code(charCode: number, fieldName: string): number {
  const decoded = charCode < 256 ? (BASE64_DECODE_TABLE[charCode] ?? -1) : -1;
  if (decoded < 0) {
    throw new CryptoError(
      'INVALID_SERIALIZATION',
      `${fieldName} contains non-standard or invalid Base64 characters`,
    );
  }
  return decoded;
}

/** Encode a UTF-8 string into bytes deterministically. */
export function encodeUtf8(value: string): Uint8Array {
  return utf8Encoder.encode(value);
}

/** Decode UTF-8 bytes strictly, failing closed on invalid/truncated sequences. */
export function decodeUtf8Strict(bytes: Uint8Array, contextLabel = 'plaintext'): string {
  try {
    return utf8Decoder.decode(bytes);
  } catch (err) {
    throw new CryptoError(
      'INVALID_SERIALIZATION',
      `Decoded ${contextLabel} is not valid UTF-8`,
      err,
    );
  }
}

/** Serialize a validated Credential payload into canonical UTF-8 JSON bytes. */
export function serializeCredentialPayload(credential: CredentialPayloadV1): Uint8Array {
  const validated = assertValidCredentialPayload(credential);
  return encodeUtf8(JSON.stringify(validated));
}

/** Parse UTF-8 decrypted bytes strictly into a validated `CredentialPayloadV1`. */
export function deserializeCredentialPayload(bytes: Uint8Array): CredentialPayloadV1 {
  const jsonText = decodeUtf8Strict(bytes, 'credential payload');
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    throw new CryptoError(
      'INVALID_CREDENTIAL_PAYLOAD',
      'Decrypted credential is not valid JSON',
      err,
    );
  }
  return assertValidCredentialPayload(parsed);
}

/** Validate and normalize a wire-format encrypted Vault Item payload (`API_CONTRACT.md` §3.3). */
export function deserializeVaultItemPayload(input: unknown): {
  readonly payload: EncryptedVaultItemPayload;
  readonly ciphertextBytes: Uint8Array;
  readonly nonceBytes: Uint8Array;
} {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    throw new CryptoError('INVALID_SERIALIZATION', 'Encrypted vault item must be an object');
  }

  const record = input as Record<string, unknown>;
  const id = assertUuidV4(record['id'], 'item.id');
  const schemaVersion = assertValidSchemaVersion(record['schema_version']);

  if (typeof record['ciphertext'] !== 'string' || typeof record['nonce'] !== 'string') {
    throw new CryptoError(
      'INVALID_SERIALIZATION',
      'Encrypted vault item ciphertext and nonce must be Base64 strings',
    );
  }

  const nonceBytes = assertValidNonceBytes(decodeBase64Strict(record['nonce'], 'item.nonce'));
  const ciphertextBytes = assertValidVaultItemCiphertextBytes(
    decodeBase64Strict(record['ciphertext'], 'item.ciphertext'),
  );

  return {
    payload: {
      id,
      ciphertext: record['ciphertext'],
      nonce: record['nonce'],
      schema_version: schemaVersion,
    },
    ciphertextBytes,
    nonceBytes,
  };
}
