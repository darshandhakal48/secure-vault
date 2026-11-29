/**
 * Public entrypoint for SecureVault's browser-only cryptographic engine.
 * Deliberately excludes raw key export helpers and internal `CryptoKey` registry accessors.
 */

export * from './config.ts';
export * from './errors.ts';
export type * from './types.ts';

export { buildAadBytes, buildSentinelAadString, buildVaultItemAadString } from './aad.ts';
export {
  aesGcmDecryptBytes,
  assertVaultSentinel,
  decryptVaultItem,
  verifyVaultSentinel,
} from './decryption.ts';
export {
  aesGcmEncryptBase64,
  aesGcmEncryptBytes,
  createVaultInitializationMaterial,
  encryptVaultItem,
  encryptVaultSentinel,
  generateNonceBytes,
} from './encryption.ts';
export {
  createVaultKeyConfig,
  deriveVaultKeyHandle,
  generateSaltBase64,
  generateSaltBytes,
  type DeriveVaultKeyParams,
} from './kdf.ts';
export {
  deriveVaultKeyInWorker,
  type KdfWorkerFactory,
  type KdfWorkerLike,
} from './kdf-worker-client.ts';
export { clearSensitiveBytes } from './key-management.ts';
export { generatePassword, randomUnbiasedInt } from './password-generator.ts';
export { analyzeVaultSecurityHealth, evaluatePasswordStrength } from './security-health.ts';
export {
  decodeBase64Strict,
  decodeUtf8Strict,
  deserializeCredentialPayload,
  deserializeVaultItemPayload,
  encodeBase64,
  encodeUtf8,
  serializeCredentialPayload,
} from './serialization.ts';
export {
  assertCanonicalUuid,
  assertCryptoCapabilities,
  assertUuidV4,
  assertValidCredentialPayload,
  assertValidEncryptionAlgorithm,
  assertValidKdfAlgorithm,
  assertValidKdfParams,
  assertValidKeyVersion,
  assertValidMasterPassword,
  assertValidNonceBytes,
  assertValidSaltBytes,
  assertValidSchemaVersion,
  assertValidSentinelCiphertextBytes,
  assertValidSentinelVersion,
  assertValidVaultItemCiphertextBytes,
  assertValidVaultKeyConfig,
  checkCryptoCapabilities,
} from './validation.ts';

