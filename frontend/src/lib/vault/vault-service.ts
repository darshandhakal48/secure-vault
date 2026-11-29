import {
  activityApi,
  isApiClientError,
  vaultApi,
  type ReencryptItemRequest,
  type VaultDto,
  type VaultItemDto,
} from '@/lib/api';
import {
  assertCryptoCapabilities,
  assertValidKdfAlgorithm,
  assertValidKdfParams,
  assertValidKeyVersion,
  verifyVaultSentinel,
  createVaultInitializationMaterial,
  decryptVaultItem,
  deriveVaultKeyInWorker,
  encryptVaultItem,
  isCryptoError,
  VAULT_ITEM_SCHEMA_VERSION,
  type CredentialPayloadV1,
  type KdfWorkerFactory,
  type VaultKeyHandle,
} from '@/lib/crypto';

export interface DecryptedVaultItem {
  readonly id: string;
  readonly vaultId: string;
  readonly schemaVersion: number;
  readonly credential: CredentialPayloadV1;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface CorruptedVaultItem {
  readonly id: string;
  readonly vaultId: string;
  readonly schemaVersion: number;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly reason: string;
}

export interface VaultRuntimeOptions {
  readonly workerFactory?: KdfWorkerFactory | undefined;
}

export interface VaultUnlockOutcome {
  readonly vault: VaultDto;
  readonly keyHandle: VaultKeyHandle;
  readonly items: readonly DecryptedVaultItem[];
  readonly corruptedItems: readonly CorruptedVaultItem[];
}

const VAULT_PAGE_LIMIT = 500;
const MAX_VAULT_PAGES = 50;

function resolveWorkerOption(
  options?: VaultRuntimeOptions,
): { readonly workerFactory: KdfWorkerFactory } | Record<string, never> {
  return options?.workerFactory ? { workerFactory: options.workerFactory } : {};
}

class VaultDomainError extends Error {
  public constructor(message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = 'VaultDomainError';
  }
}

/** Map `ApiClientError`, `VaultDomainError`, or `CryptoError` to clear, non-sensitive UI guidance. */
export function formatVaultOperationError(error: unknown): string {
  if (error instanceof VaultDomainError) {
    return error.message;
  }

  if (isCryptoError(error)) {
    switch (error.code) {
      case 'DECRYPTION_FAILED':
        return 'Incorrect Master Password or encrypted data failed integrity verification.';
      case 'PAYLOAD_TOO_LARGE':
        return 'This Credential exceeds the 16 KiB encrypted payload limit. Shorten notes or tags.';
      case 'WEB_CRYPTO_UNAVAILABLE':
        return 'SecureVault requires Web Crypto and WebAssembly in a supported modern browser.';
      case 'VAULT_LOCKED':
        return 'Your Vault is locked. Unlock it with your Master Password to continue.';
      case 'INVALID_KDF_CONFIG':
      case 'UNSUPPORTED_VERSION':
        return 'Vault cryptographic metadata uses unsupported parameters or version.';
      default:
        return error.message;
    }
  }

  if (isApiClientError(error)) {
    if (error.isUnauthorized) {
      return 'Your Session has expired or was revoked. Please sign in again.';
    }
    if (error.isConflict) {
      return error.message || 'Vault state changed concurrently. Reload and try again.';
    }
    if (error.code === 'PAYLOAD_TOO_LARGE') {
      return 'Encrypted re-encryption request exceeded the 2 MiB server limit.';
    }
    return error.message;
  }

  return 'An unexpected error occurred while processing your Vault request.';
}

/** Generate client-side Argon2id/AES-GCM initialization material inside a Web Worker and persist metadata. */
export async function initializeUserVault(
  params: { readonly userId: string; readonly masterPassword: string },
  options?: VaultRuntimeOptions,
): Promise<{ readonly vault: VaultDto; readonly keyHandle: VaultKeyHandle }> {
  assertCryptoCapabilities();

  const material = await createVaultInitializationMaterial({
    masterPassword: params.masterPassword,
    userId: params.userId,
    useWorker: true,
    ...resolveWorkerOption(options),
  });

  try {
    const vault = await vaultApi.initializeVault({
      kdf_algorithm: material.kdf_algorithm,
      kdf_params: material.kdf_params,
      kdf_salt: material.kdf_salt,
      encryption_algorithm: material.encryption_algorithm,
      encrypted_sentinel: material.encrypted_sentinel,
      verification_nonce: material.verification_nonce,
    });
    return { vault, keyHandle: material.keyHandle };
  } catch (err) {
    material.keyHandle.lock();
    throw err;
  }
}

/** Retrieve all opaque encrypted Vault Items owned by the current Regular User in bounded batches. */
export async function fetchAllEncryptedVaultItems(): Promise<readonly VaultItemDto[]> {
  const seen = new Set<string>();
  const all: VaultItemDto[] = [];
  let offset = 0;

  for (let page = 0; page < MAX_VAULT_PAGES; page += 1) {
    const res = await vaultApi.listVaultItems({
      query: { limit: VAULT_PAGE_LIMIT, offset },
    });

    for (const item of res.items) {
      if (!seen.has(item.id)) {
        seen.add(item.id);
        all.push(item);
      }
    }

    if (res.items.length < VAULT_PAGE_LIMIT) {
      break;
    }
    offset += VAULT_PAGE_LIMIT;
  }

  return all;
}

/** Decrypt all opaque Vault Items locally, quarantining any item failing AES-GCM authentication. */
export async function decryptVaultItemsCollection(params: {
  readonly keyHandle: VaultKeyHandle;
  readonly vaultId: string;
  readonly rawItems: readonly VaultItemDto[];
}): Promise<{
  readonly items: readonly DecryptedVaultItem[];
  readonly corruptedItems: readonly CorruptedVaultItem[];
}> {
  const items: DecryptedVaultItem[] = [];
  const corruptedItems: CorruptedVaultItem[] = [];

  for (const raw of params.rawItems) {
    try {
      const decrypted = await decryptVaultItem({
        keyHandle: params.keyHandle,
        vaultId: params.vaultId,
        item: {
          id: raw.id,
          ciphertext: raw.ciphertext,
          nonce: raw.nonce,
          schema_version: raw.schema_version,
        },
      });
      items.push({
        id: decrypted.id,
        vaultId: raw.vault_id,
        schemaVersion: decrypted.schemaVersion,
        credential: decrypted.credential,
        createdAt: raw.created_at,
        updatedAt: raw.updated_at,
      });
    } catch (err) {
      corruptedItems.push({
        id: raw.id,
        vaultId: raw.vault_id,
        schemaVersion: raw.schema_version,
        createdAt: raw.created_at,
        updatedAt: raw.updated_at,
        reason: isCryptoError(err) ? err.message : 'Vault item failed local decryption.',
      });
    }
  }

  return { items, corruptedItems };
}

/**
 * Unlock the user's Vault locally by deriving the key in a Web Worker, verifying the AES-GCM
 * sentinel against `user_id`, fetching bounded encrypted items, and decrypting in memory only.
 */
export async function unlockUserVault(
  params: { readonly userId: string; readonly masterPassword: string },
  options?: VaultRuntimeOptions,
): Promise<VaultUnlockOutcome> {
  assertCryptoCapabilities();
  const vault = await vaultApi.getVault();

  assertValidKdfAlgorithm(vault.kdf_algorithm);
  assertValidKdfParams(vault.kdf_params);
  assertValidKeyVersion(vault.key_version);

  const keyHandle = await deriveVaultKeyInWorker(
    {
      masterPassword: params.masterPassword,
      kdfAlgorithm: vault.kdf_algorithm,
      kdfParams: vault.kdf_params,
      kdfSaltBase64: vault.kdf_salt,
      keyVersion: vault.key_version,
    },
    options?.workerFactory,
  );

  try {
    const valid = await verifyVaultSentinel({
      keyHandle,
      userId: params.userId,
      encryptedSentinelBase64: vault.encrypted_sentinel,
      verificationNonceBase64: vault.verification_nonce,
      encryptionAlgorithm: vault.encryption_algorithm,
    });

    if (!valid) {
      keyHandle.lock();
      throw new VaultDomainError('Incorrect Master Password or corrupted verification sentinel.');
    }

    const rawItems = await fetchAllEncryptedVaultItems();
    const { items, corruptedItems } = await decryptVaultItemsCollection({
      keyHandle,
      vaultId: vault.id,
      rawItems,
    });

    // Best-effort allowlisted telemetry (`ADR-0003`): failure never blocks unlock.
    void activityApi.recordClientEvent({ event_type: 'vault_unlocked' }).catch(() => undefined);

    return {
      vault,
      keyHandle,
      items,
      corruptedItems,
    };
  } catch (err) {
    keyHandle.lock();
    throw err;
  }
}

/** Encrypt a Credential with a fresh UUIDv4 + 12-byte nonce + canonical AAD and persist ciphertext. */
export async function createEncryptedVaultItem(params: {
  readonly keyHandle: VaultKeyHandle;
  readonly vaultId: string;
  readonly credential: CredentialPayloadV1;
}): Promise<DecryptedVaultItem> {
  const encrypted = await encryptVaultItem({
    keyHandle: params.keyHandle,
    vaultId: params.vaultId,
    schemaVersion: VAULT_ITEM_SCHEMA_VERSION,
    credential: params.credential,
  });

  const saved = await vaultApi.createVaultItem(encrypted);
  const decrypted = await decryptVaultItem({
    keyHandle: params.keyHandle,
    vaultId: params.vaultId,
    item: saved,
  });

  return {
    id: saved.id,
    vaultId: saved.vault_id,
    schemaVersion: decrypted.schemaVersion,
    credential: decrypted.credential,
    createdAt: saved.created_at,
    updatedAt: saved.updated_at,
  };
}

/** Retrieve a single encrypted Vault Item from the backend and verify/decrypt it locally. */
export async function fetchAndDecryptSingleVaultItem(params: {
  readonly keyHandle: VaultKeyHandle;
  readonly vaultId: string;
  readonly itemId: string;
}): Promise<DecryptedVaultItem> {
  const saved = await vaultApi.getVaultItem(params.itemId);
  if (saved.id !== params.itemId || saved.vault_id !== params.vaultId) {
    throw new VaultDomainError('Vault Item identity mismatch detected during verification.');
  }

  const decrypted = await decryptVaultItem({
    keyHandle: params.keyHandle,
    vaultId: params.vaultId,
    item: saved,
  });

  return {
    id: saved.id,
    vaultId: saved.vault_id,
    schemaVersion: decrypted.schemaVersion,
    credential: decrypted.credential,
    createdAt: saved.created_at,
    updatedAt: saved.updated_at,
  };
}

/** Re-encrypt an updated Credential preserving its immutable `itemId` and canonical AAD. */
export async function updateEncryptedVaultItem(params: {
  readonly keyHandle: VaultKeyHandle;
  readonly vaultId: string;
  readonly itemId: string;
  readonly credential: CredentialPayloadV1;
}): Promise<DecryptedVaultItem> {
  const encrypted = await encryptVaultItem({
    keyHandle: params.keyHandle,
    vaultId: params.vaultId,
    itemId: params.itemId,
    schemaVersion: VAULT_ITEM_SCHEMA_VERSION,
    credential: params.credential,
  });

  const saved = await vaultApi.updateVaultItem(params.itemId, {
    ciphertext: encrypted.ciphertext,
    nonce: encrypted.nonce,
    schema_version: encrypted.schema_version,
  });

  const decrypted = await decryptVaultItem({
    keyHandle: params.keyHandle,
    vaultId: params.vaultId,
    item: saved,
  });

  return {
    id: saved.id,
    vaultId: saved.vault_id,
    schemaVersion: decrypted.schemaVersion,
    credential: decrypted.credential,
    createdAt: saved.created_at,
    updatedAt: saved.updated_at,
  };
}

/**
 * Atomic Master Password rotation (`SECURITY_ARCHITECTURE.md` §2.4):
 * verifies current sentinel locally, decrypts all stored items, derives new key inside a Web Worker,
 * re-encrypts all items with fresh nonces, submits `PUT /api/v1/vault/re-encrypt`, and swaps keys
 * only upon `200 OK`.
 */
export async function rotateMasterPasswordAndReencrypt(
  params: {
    readonly userId: string;
    readonly currentMasterPassword: string;
    readonly newMasterPassword: string;
  },
  options?: VaultRuntimeOptions,
): Promise<{
  readonly vault: VaultDto;
  readonly keyHandle: VaultKeyHandle;
  readonly items: readonly DecryptedVaultItem[];
}> {
  assertCryptoCapabilities();
  const currentVault = await vaultApi.getVault();
  assertValidKdfAlgorithm(currentVault.kdf_algorithm);
  assertValidKdfParams(currentVault.kdf_params);
  assertValidKeyVersion(currentVault.key_version);

  const oldHandle = await deriveVaultKeyInWorker(
    {
      masterPassword: params.currentMasterPassword,
      kdfAlgorithm: currentVault.kdf_algorithm,
      kdfParams: currentVault.kdf_params,
      kdfSaltBase64: currentVault.kdf_salt,
      keyVersion: currentVault.key_version,
    },
    options?.workerFactory,
  );

  let newHandle: VaultKeyHandle | null = null;
  try {
    const valid = await verifyVaultSentinel({
      keyHandle: oldHandle,
      userId: params.userId,
      encryptedSentinelBase64: currentVault.encrypted_sentinel,
      verificationNonceBase64: currentVault.verification_nonce,
      encryptionAlgorithm: currentVault.encryption_algorithm,
    });

    if (!valid) {
      throw new VaultDomainError('Current Master Password is incorrect.');
    }

    const rawItems = await fetchAllEncryptedVaultItems();
    const { items: decryptedItems, corruptedItems } = await decryptVaultItemsCollection({
      keyHandle: oldHandle,
      vaultId: currentVault.id,
      rawItems,
    });

    if (corruptedItems.length > 0) {
      throw new VaultDomainError(
        `Cannot rotate Master Password while ${corruptedItems.length} Vault Item(s) fail integrity verification.`,
      );
    }

    const newMaterial = await createVaultInitializationMaterial({
      masterPassword: params.newMasterPassword,
      userId: params.userId,
      keyVersion: currentVault.key_version + 1,
      useWorker: true,
      ...resolveWorkerOption(options),
    });
    newHandle = newMaterial.keyHandle;

    const reencryptedPayloadItems: ReencryptItemRequest[] = [];
    for (const item of decryptedItems) {
      const reencrypted = await encryptVaultItem({
        keyHandle: newMaterial.keyHandle,
        vaultId: currentVault.id,
        itemId: item.id,
        schemaVersion: item.schemaVersion,
        credential: item.credential,
      });
      reencryptedPayloadItems.push(reencrypted);
    }

    const updatedVault = await vaultApi.reencryptVault({
      expected_key_version: currentVault.key_version,
      kdf_algorithm: newMaterial.kdf_algorithm,
      kdf_params: newMaterial.kdf_params,
      kdf_salt: newMaterial.kdf_salt,
      encrypted_sentinel: newMaterial.encrypted_sentinel,
      verification_nonce: newMaterial.verification_nonce,
      items: reencryptedPayloadItems,
    });

    const refreshedItems: DecryptedVaultItem[] = decryptedItems.map((item) => ({
      ...item,
      updatedAt: updatedVault.updated_at,
    }));

    const committedHandle = newMaterial.keyHandle;
    newHandle = null;

    return {
      vault: updatedVault,
      keyHandle: committedHandle,
      items: refreshedItems,
    };
  } catch (err) {
    newHandle?.lock();
    throw err;
  } finally {
    oldHandle.lock();
  }
}
