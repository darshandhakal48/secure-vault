import { CRYPTO_SPEC_VERSION, SENTINEL_AAD_VERSION } from './config.ts';
import { CryptoError } from './errors.ts';
import { encodeUtf8 } from './serialization.ts';
import type { AadContext } from './types.ts';
import {
  assertCanonicalUuid,
  assertUuidV4,
  assertValidSchemaVersion,
  assertValidSentinelVersion,
} from './validation.ts';

/**
 * Construct canonical sentinel AAD:
 * `"securevault:v1:sentinel:{user_id}:1"` (`API_CONTRACT.md` §4, `SECURITY_ARCHITECTURE.md` §2.2).
 */
export function buildSentinelAadString(
  userId: string,
  sentinelVersion = SENTINEL_AAD_VERSION,
): string {
  const normalizedUserId = assertCanonicalUuid(userId, 'userId');
  const version = assertValidSentinelVersion(sentinelVersion);
  return `securevault:${CRYPTO_SPEC_VERSION}:sentinel:${normalizedUserId}:${version}`;
}

/**
 * Construct canonical Vault Item AAD:
 * `"securevault:v1:item:{vault_id}:{item_id}:{schema_version}"` (`API_CONTRACT.md` §4, ADR-0001).
 */
export function buildVaultItemAadString(
  vaultId: string,
  itemId: string,
  schemaVersion: number,
): string {
  const normalizedVaultId = assertCanonicalUuid(vaultId, 'vaultId');
  const normalizedItemId = assertUuidV4(itemId, 'itemId');
  const validatedSchema = assertValidSchemaVersion(schemaVersion);
  return `securevault:${CRYPTO_SPEC_VERSION}:item:${normalizedVaultId}:${normalizedItemId}:${validatedSchema}`;
}

/** Encode canonical string AAD into deterministic UTF-8 bytes for `crypto.subtle`. */
export function buildAadBytes(context: AadContext): Uint8Array {
  if (typeof context !== 'object' || context === null) {
    throw new CryptoError('INVALID_AAD', 'AAD context must be an object');
  }

  switch (context.kind) {
    case 'sentinel':
      return encodeUtf8(
        buildSentinelAadString(context.userId, context.sentinelVersion ?? SENTINEL_AAD_VERSION),
      );
    case 'item':
      return encodeUtf8(
        buildVaultItemAadString(context.vaultId, context.itemId, context.schemaVersion),
      );
  }
}

