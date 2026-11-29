import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';

import { notify } from '@/components/feedback';
import { useAuth } from '@/hooks/use-auth';
import { useVaultAutoLock } from '@/hooks/use-vault-auto-lock';
import { useVaultState } from '@/hooks/use-vault-state';
import { activityApi, subscribeUnauthorized, vaultApi, type VaultDto } from '@/lib/api';
import { clearPendingClipboardTimers } from '@/lib/clipboard';
import type { CredentialPayloadV1, KdfWorkerFactory } from '@/lib/crypto';
import {
  getDefaultPreferences,
  loadUserPreferences,
  saveUserPreferences,
  type UserPreferences,
} from '@/lib/preferences';
import {
  createEncryptedVaultItem,
  fetchAndDecryptSingleVaultItem,
  initializeUserVault,
  rotateMasterPasswordAndReencrypt,
  unlockUserVault,
  updateEncryptedVaultItem,
  type CorruptedVaultItem,
  type DecryptedVaultItem,
} from '@/lib/vault';

import {
  VaultSessionContext,
  type VaultCategoryFilter,
  type VaultSessionContextValue,
  type VaultSortOrder,
} from './vault-session-context';

interface UnlockedSessionBucket {
  readonly ownerId: string;
  readonly handleId: string;
  readonly vaultMetadata: VaultDto;
  readonly items: readonly DecryptedVaultItem[];
  readonly corruptedItems: readonly CorruptedVaultItem[];
}

export interface VaultSessionProviderProps {
  readonly children: ReactNode;
  readonly kdfWorkerFactory?: KdfWorkerFactory | undefined;
}

/**
 * Coordinates unlocked decrypted Credentials, search/filter UI state, preferences,
 * and inactivity auto-locking strictly in memory scoped to the authenticated Regular User.
 * Never persists secrets or decrypted records, and immediately exposes empty state when locked.
 */
export function VaultSessionProvider({ children, kdfWorkerFactory }: VaultSessionProviderProps) {
  const { user, isAuthenticated, refreshSession } = useAuth();
  const { vaultState, isApplicable, keyHandle, lockVault, setUnlockedKeyHandle } = useVaultState();

  const [bucket, setBucket] = useState<UnlockedSessionBucket | null>(null);
  const [searchQuery, setSearchQueryState] = useState('');
  const [categoryFilter, setCategoryFilterState] = useState<VaultCategoryFilter>('all');
  const [sortOrder, setSortOrderState] = useState<VaultSortOrder>('updated_desc');
  const [isBusy, setIsBusy] = useState(false);
  const [prefsOverride, setPrefsOverride] = useState<{
    readonly userId: string;
    readonly prefs: UserPreferences;
  } | null>(null);

  const currentUserId = user?.id ?? null;

  const preferences = useMemo<UserPreferences>(() => {
    if (!currentUserId || !isRegularUser(isAuthenticated, user?.role)) {
      return getDefaultPreferences();
    }
    if (prefsOverride && prefsOverride.userId === currentUserId) {
      return prefsOverride.prefs;
    }
    return loadUserPreferences(currentUserId);
  }, [currentUserId, isAuthenticated, user?.role, prefsOverride]);

  const activeBucket = useMemo<UnlockedSessionBucket | null>(() => {
    if (
      !isApplicable ||
      vaultState !== 'unlocked' ||
      !keyHandle ||
      !keyHandle.isUnlocked() ||
      !currentUserId ||
      !bucket ||
      bucket.ownerId !== currentUserId ||
      bucket.handleId !== keyHandle.handleId
    ) {
      return null;
    }
    return bucket;
  }, [isApplicable, vaultState, keyHandle, currentUserId, bucket]);

  const clearDecryptedMemory = useCallback((): void => {
    clearPendingClipboardTimers();
    setBucket(null);
    setSearchQueryState('');
    setCategoryFilterState('all');
    setSortOrderState('updated_desc');
  }, []);

  useEffect(() => {
    return subscribeUnauthorized(() => {
      clearDecryptedMemory();
    });
  }, [clearDecryptedMemory]);

  useEffect(() => {
    if (vaultState !== 'unlocked') {
      clearPendingClipboardTimers();
    }
  }, [vaultState]);

  const handleLockVault = useCallback(
    (reason?: 'manual' | 'auto'): void => {
      clearDecryptedMemory();
      lockVault();

      if (reason && isApplicable) {
        const eventType = reason === 'auto' ? 'vault_locked_auto' : 'vault_locked_manual';
        void activityApi.recordClientEvent({ event_type: eventType }).catch(() => undefined);
      }

      if (reason === 'auto') {
        notify.warning('Vault locked due to inactivity', {
          description: 'Encryption key and decrypted credentials were cleared from memory.',
        });
      }
    },
    [clearDecryptedMemory, lockVault, isApplicable],
  );

  const handleAutoLock = useCallback((): void => {
    handleLockVault('auto');
  }, [handleLockVault]);

  useVaultAutoLock({
    enabled: isApplicable && vaultState === 'unlocked' && activeBucket !== null,
    timeoutMinutes: preferences.autoLockMinutes,
    onAutoLock: handleAutoLock,
  });

  const updatePreferences = useCallback(
    (next: UserPreferences): UserPreferences => {
      if (!currentUserId) {
        return getDefaultPreferences();
      }
      const saved = saveUserPreferences(currentUserId, next);
      setPrefsOverride({ userId: currentUserId, prefs: saved });
      return saved;
    },
    [currentUserId],
  );

  const initializeVault = useCallback(
    async (masterPassword: string): Promise<VaultDto> => {
      if (!user || !isApplicable) {
        throw new Error('Only authenticated Regular Users can initialize a Vault.');
      }
      setIsBusy(true);
      try {
        const { vault, keyHandle: newHandle } = await initializeUserVault(
          { userId: user.id, masterPassword },
          { workerFactory: kdfWorkerFactory },
        );
        try {
          await refreshSession();
        } catch {
          // Keep unlocked if vault creation succeeded cleanly; state reconciles via /me.
        }
        setUnlockedKeyHandle(newHandle);
        setBucket({
          ownerId: user.id,
          handleId: newHandle.handleId,
          vaultMetadata: vault,
          items: [],
          corruptedItems: [],
        });
        return vault;
      } finally {
        setIsBusy(false);
      }
    },
    [user, isApplicable, kdfWorkerFactory, refreshSession, setUnlockedKeyHandle],
  );

  const unlockVault = useCallback(
    async (masterPassword: string): Promise<void> => {
      if (!user || !isApplicable) {
        throw new Error('Only authenticated Regular Users can unlock a Vault.');
      }
      setIsBusy(true);
      try {
        const outcome = await unlockUserVault(
          { userId: user.id, masterPassword },
          { workerFactory: kdfWorkerFactory },
        );
        setUnlockedKeyHandle(outcome.keyHandle);
        setBucket({
          ownerId: user.id,
          handleId: outcome.keyHandle.handleId,
          vaultMetadata: outcome.vault,
          items: outcome.items,
          corruptedItems: outcome.corruptedItems,
        });
      } finally {
        setIsBusy(false);
      }
    },
    [user, isApplicable, kdfWorkerFactory, setUnlockedKeyHandle],
  );

  const activeVaultId = activeBucket?.vaultMetadata.id ?? null;
  const isUnlockedBucketActive = activeBucket !== null;

  const createItem = useCallback(
    async (credential: CredentialPayloadV1): Promise<DecryptedVaultItem> => {
      if (!activeVaultId || !keyHandle || !keyHandle.isUnlocked()) {
        throw new Error('Vault must be unlocked to create a Credential.');
      }
      setIsBusy(true);
      try {
        const created = await createEncryptedVaultItem({
          keyHandle,
          vaultId: activeVaultId,
          credential,
        });
        setBucket((prev) =>
          prev && prev.handleId === keyHandle.handleId
            ? { ...prev, items: [created, ...prev.items] }
            : prev,
        );
        return created;
      } finally {
        setIsBusy(false);
      }
    },
    [activeVaultId, keyHandle],
  );

  const refreshSingleItem = useCallback(
    async (itemId: string): Promise<DecryptedVaultItem> => {
      if (!activeVaultId || !keyHandle || !keyHandle.isUnlocked()) {
        throw new Error('Vault must be unlocked to view a Credential.');
      }
      const decrypted = await fetchAndDecryptSingleVaultItem({
        keyHandle,
        vaultId: activeVaultId,
        itemId,
      });
      setBucket((prev) => {
        if (!prev || prev.handleId !== keyHandle.handleId) {
          return prev;
        }
        const exists = prev.items.some((entry) => entry.id === decrypted.id);
        const nextItems = exists
          ? prev.items.map((entry) => (entry.id === decrypted.id ? decrypted : entry))
          : [decrypted, ...prev.items];
        return { ...prev, items: nextItems };
      });
      return decrypted;
    },
    [activeVaultId, keyHandle],
  );

  const updateItem = useCallback(
    async (itemId: string, credential: CredentialPayloadV1): Promise<DecryptedVaultItem> => {
      if (!activeVaultId || !keyHandle || !keyHandle.isUnlocked()) {
        throw new Error('Vault must be unlocked to update a Credential.');
      }
      setIsBusy(true);
      try {
        const updated = await updateEncryptedVaultItem({
          keyHandle,
          vaultId: activeVaultId,
          itemId,
          credential,
        });
        setBucket((prev) =>
          prev && prev.handleId === keyHandle.handleId
            ? {
                ...prev,
                items: prev.items.map((entry) => (entry.id === updated.id ? updated : entry)),
              }
            : prev,
        );
        return updated;
      } finally {
        setIsBusy(false);
      }
    },
    [activeVaultId, keyHandle],
  );

  const deleteItem = useCallback(
    async (itemId: string): Promise<void> => {
      if (!keyHandle || !keyHandle.isUnlocked()) {
        throw new Error('Vault must be unlocked to delete a Credential.');
      }
      setIsBusy(true);
      try {
        await vaultApi.deleteVaultItem(itemId);
        setBucket((prev) =>
          prev && prev.handleId === keyHandle.handleId
            ? {
                ...prev,
                items: prev.items.filter((entry) => entry.id !== itemId),
                corruptedItems: prev.corruptedItems.filter((entry) => entry.id !== itemId),
              }
            : prev,
        );
      } finally {
        setIsBusy(false);
      }
    },
    [keyHandle],
  );

  const reencryptMasterPassword = useCallback(
    async (currentMasterPassword: string, newMasterPassword: string): Promise<VaultDto> => {
      if (!user || !isApplicable) {
        throw new Error('Only authenticated Regular Users can rotate a Master Password.');
      }
      setIsBusy(true);
      try {
        const outcome = await rotateMasterPasswordAndReencrypt(
          {
            userId: user.id,
            currentMasterPassword,
            newMasterPassword,
          },
          { workerFactory: kdfWorkerFactory },
        );
        setUnlockedKeyHandle(outcome.keyHandle);
        setBucket({
          ownerId: user.id,
          handleId: outcome.keyHandle.handleId,
          vaultMetadata: outcome.vault,
          items: outcome.items,
          corruptedItems: [],
        });
        return outcome.vault;
      } finally {
        setIsBusy(false);
      }
    },
    [user, isApplicable, kdfWorkerFactory, setUnlockedKeyHandle],
  );

  const setSearchQuery = useCallback(
    (query: string) => {
      setSearchQueryState(isUnlockedBucketActive ? query : '');
    },
    [isUnlockedBucketActive],
  );

  const setCategoryFilter = useCallback(
    (category: VaultCategoryFilter) => {
      setCategoryFilterState(isUnlockedBucketActive ? category : 'all');
    },
    [isUnlockedBucketActive],
  );

  const setSortOrder = useCallback(
    (sort: VaultSortOrder) => {
      setSortOrderState(isUnlockedBucketActive ? sort : 'updated_desc');
    },
    [isUnlockedBucketActive],
  );

  const value = useMemo<VaultSessionContextValue>(
    () => ({
      vaultMetadata: activeBucket?.vaultMetadata ?? null,
      items: activeBucket?.items ?? [],
      corruptedItems: activeBucket?.corruptedItems ?? [],
      searchQuery: activeBucket ? searchQuery : '',
      categoryFilter: activeBucket ? categoryFilter : 'all',
      sortOrder: activeBucket ? sortOrder : 'updated_desc',
      preferences,
      isBusy,
      workerFactory: kdfWorkerFactory,
      setSearchQuery,
      setCategoryFilter,
      setSortOrder,
      updatePreferences,
      initializeVault,
      unlockVault,
      lockVault: handleLockVault,
      createItem,
      refreshSingleItem,
      updateItem,
      deleteItem,
      reencryptMasterPassword,
    }),
    [
      activeBucket,
      searchQuery,
      categoryFilter,
      sortOrder,
      preferences,
      isBusy,
      kdfWorkerFactory,
      setSearchQuery,
      setCategoryFilter,
      setSortOrder,
      updatePreferences,
      initializeVault,
      unlockVault,
      handleLockVault,
      createItem,
      refreshSingleItem,
      updateItem,
      deleteItem,
      reencryptMasterPassword,
    ],
  );

  return <VaultSessionContext.Provider value={value}>{children}</VaultSessionContext.Provider>;
}

function isRegularUser(isAuthenticated: boolean, role: string | undefined): boolean {
  return isAuthenticated && role === 'user';
}
