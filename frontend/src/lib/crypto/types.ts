import type { CREDENTIAL_CATEGORIES, ENCRYPTION_ALGORITHM, KDF_ALGORITHM } from './config.ts';

export type KdfAlgorithm = typeof KDF_ALGORITHM;
export type EncryptionAlgorithm = typeof ENCRYPTION_ALGORITHM;
export type CredentialCategory = (typeof CREDENTIAL_CATEGORIES)[number];

/** Approved Argon2id KDF parameter shape persisted in `vaults.kdf_params`. */
export interface KdfParams {
  readonly memory_kib: number;
  readonly iterations: number;
  readonly parallelism: number;
}

/** Untrusted or validated client-side vault KDF configuration. */
export interface VaultKeyConfig {
  readonly kdfAlgorithm: KdfAlgorithm;
  readonly kdfParams: KdfParams;
  readonly kdfSaltBase64: string;
  readonly keyVersion: number;
}

/**
 * Opaque handle referencing an in-memory non-extractable AES-256-GCM `CryptoKey`.
 * Key material resides solely in a private module-scoped `WeakMap` and cannot be
 * serialized or inspected via `JSON.stringify` or object enumeration.
 */
export interface VaultKeyHandle {
  readonly handleId: string;
  readonly keyVersion: number;
  readonly algorithm: EncryptionAlgorithm;
  readonly isUnlocked: () => boolean;
  readonly lock: () => void;
}

/** Canonical AAD context for the vault verification sentinel (`schema = 1`). */
export interface SentinelAadContext {
  readonly kind: 'sentinel';
  readonly userId: string;
  readonly sentinelVersion?: number;
}

/** Canonical AAD context binding ciphertext to `(vault_id, item_id, schema_version)`. */
export interface VaultItemAadContext {
  readonly kind: 'item';
  readonly vaultId: string;
  readonly itemId: string;
  readonly schemaVersion: number;
}

export type AadContext = SentinelAadContext | VaultItemAadContext;

/** Plaintext credential schema (`schema_version = 1`) encrypted inside `vault_items.ciphertext`. */
export interface CredentialPayloadV1 {
  readonly serviceName: string;
  readonly websiteUrl: string;
  readonly username: string;
  readonly password: string;
  readonly category: CredentialCategory;
  readonly notes?: string;
  readonly tags?: readonly string[];
}

/** Base64-encoded AES-256-GCM ciphertext (`ciphertext || tag`) and 12-byte nonce. */
export interface EncryptedBlob {
  readonly ciphertextBase64: string;
  readonly nonceBase64: string;
}

/** Inputs to encrypt a credential into an opaque serialized Vault Item payload. */
export interface EncryptVaultItemInput {
  readonly keyHandle: VaultKeyHandle;
  readonly vaultId: string;
  readonly itemId?: string;
  readonly schemaVersion?: number;
  readonly credential: CredentialPayloadV1;
}

/** Wire-compatible encrypted Vault Item payload (`API_CONTRACT.md` §3.3). */
export interface EncryptedVaultItemPayload {
  readonly id: string;
  readonly ciphertext: string;
  readonly nonce: string;
  readonly schema_version: number;
}

/** Inputs required to decrypt and authenticate an opaque Vault Item payload. */
export interface DecryptVaultItemInput {
  readonly keyHandle: VaultKeyHandle;
  readonly vaultId: string;
  readonly item: EncryptedVaultItemPayload;
}

/** Validated and decrypted Credential output tied to its item identity. */
export interface DecryptedVaultItemResult {
  readonly id: string;
  readonly schemaVersion: number;
  readonly credential: CredentialPayloadV1;
}

/** Client-generated Vault Initialization payload alongside the unlocked key handle. */
export interface VaultInitializationMaterial {
  readonly kdf_algorithm: KdfAlgorithm;
  readonly kdf_params: KdfParams;
  readonly kdf_salt: string;
  readonly encryption_algorithm: EncryptionAlgorithm;
  readonly encrypted_sentinel: string;
  readonly verification_nonce: string;
  readonly key_version: number;
  readonly keyHandle: VaultKeyHandle;
}

/** Verification inputs for unlocking an existing vault via its stored sentinel. */
export interface VerifyVaultSentinelInput {
  readonly keyHandle: VaultKeyHandle;
  readonly userId: string;
  readonly encryptedSentinelBase64: string;
  readonly verificationNonceBase64: string;
  readonly encryptionAlgorithm: string;
}

/** Result from testing required browser Web Crypto / WASM / CSPRNG capabilities. */
export interface CryptoCapabilityStatus {
  readonly supported: boolean;
  readonly missingCapabilities: readonly string[];
}

/** Configurable options for the zero-modulo-bias CSPRNG password generator. */
export interface PasswordGeneratorOptions {
  readonly length?: number;
  readonly uppercase?: boolean;
  readonly lowercase?: boolean;
  readonly numbers?: boolean;
  readonly symbols?: boolean;
}

/** Result produced by password generation. */
export interface GeneratedPasswordResult {
  readonly password: string;
  readonly length: number;
  readonly charsetSize: number;
}

/** Offline strength classification derived from `@zxcvbn-ts`. */
export interface PasswordStrengthResult {
  readonly score: 0 | 1 | 2 | 3 | 4;
  readonly crackTimeDisplay: string;
  readonly warning: string;
  readonly suggestions: readonly string[];
  readonly isWeak: boolean;
}

/** Decrypted credential candidate evaluated during Security Health computation. */
export interface HealthEvaluationCredential {
  readonly id: string;
  readonly serviceName: string;
  readonly username: string;
  readonly password: string;
}

/** Per-credential local Security Health classification. */
export interface CredentialHealthStatus {
  readonly id: string;
  readonly serviceName: string;
  readonly username: string;
  readonly score: 0 | 1 | 2 | 3 | 4;
  readonly isWeak: boolean;
  readonly isShort: boolean;
  readonly isReused: boolean;
  readonly needsReview: boolean;
}

/** Aggregated in-memory Security Health summary (never persisted). */
export interface VaultSecurityHealthReport {
  readonly totalCount: number;
  readonly weakCount: number;
  readonly shortCount: number;
  readonly reusedCount: number;
  readonly needsReviewCount: number;
  readonly items: readonly CredentialHealthStatus[];
  readonly reusedGroups: readonly {
    readonly count: number;
    readonly itemIds: readonly string[];
  }[];
}

