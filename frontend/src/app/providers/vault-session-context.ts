import { createContext } from 'react';

import type { KdfWorkerFactory } from '@/lib/crypto';
import type { VaultDto } from '@/lib/api';
import type { UserPreferences } from '@/lib/preferences';
import type { CorruptedVaultItem, DecryptedVaultItem } from '@/lib/vault';
import type { CredentialCategory, CredentialPayloadV1 } from '@/lib/crypto';

export type VaultSortOrder = 'updated_desc' | 'name_asc' | 'category_asc';
export type VaultCategoryFilter = 'all' | CredentialCategory;

export interface VaultSessionContextValue {
  readonly vaultMetadata: VaultDto | null;
  readonly items: readonly DecryptedVaultItem[];
  readonly corruptedItems: readonly CorruptedVaultItem[];
  readonly searchQuery: string;
  readonly categoryFilter: VaultCategoryFilter;
  readonly sortOrder: VaultSortOrder;
  readonly preferences: UserPreferences;
  readonly isBusy: boolean;
  readonly workerFactory: KdfWorkerFactory | undefined;
  readonly setSearchQuery: (query: string) => void;
  readonly setCategoryFilter: (category: VaultCategoryFilter) => void;
  readonly setSortOrder: (sort: VaultSortOrder) => void;
  readonly updatePreferences: (next: UserPreferences) => UserPreferences;
  readonly initializeVault: (masterPassword: string) => Promise<VaultDto>;
  readonly unlockVault: (masterPassword: string) => Promise<void>;
  readonly lockVault: (reason?: 'manual' | 'auto') => void;
  readonly createItem: (credential: CredentialPayloadV1) => Promise<DecryptedVaultItem>;
  readonly refreshSingleItem: (itemId: string) => Promise<DecryptedVaultItem>;
  readonly updateItem: (
    itemId: string,
    credential: CredentialPayloadV1,
  ) => Promise<DecryptedVaultItem>;
  readonly deleteItem: (itemId: string) => Promise<void>;
  readonly reencryptMasterPassword: (
    currentMasterPassword: string,
    newMasterPassword: string,
  ) => Promise<VaultDto>;
}

export const VaultSessionContext = createContext<VaultSessionContextValue | null>(null);
