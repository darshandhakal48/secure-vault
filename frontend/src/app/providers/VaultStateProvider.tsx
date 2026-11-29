import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';

import { useAuth } from '@/hooks/use-auth';
import type { KdfWorkerFactory, VaultKeyHandle } from '@/lib/crypto';

import {
  VaultStateContext,
  type VaultOperationalState,
  type VaultStateContextValue,
} from './vault-state-context';
import { VaultSessionProvider } from './VaultSessionProvider';

interface HeldKeyEntry {
  readonly userId: string;
  readonly handle: VaultKeyHandle;
}

export interface VaultStateProviderProps {
  readonly children: ReactNode;
  readonly kdfWorkerFactory?: KdfWorkerFactory | undefined;
}

/**
 * Coordinates non-secret browser Vault State (`uninitialized` | `locked` | `unlocked`)
 * strictly in memory. Never persists keys, Master Passwords, or auto-decrypts on boot.
 */
export function VaultStateProvider({ children, kdfWorkerFactory }: VaultStateProviderProps) {
  const { isAuthenticated, user } = useAuth();
  const [heldEntry, setHeldEntry] = useState<HeldKeyEntry | null>(null);

  const isRegularUser = isAuthenticated && user?.role === 'user';
  const activeKeyHandle =
    isRegularUser && user && heldEntry?.userId === user.id ? heldEntry.handle : null;

  const lockVault = useCallback((): void => {
    setHeldEntry((prev) => {
      prev?.handle.lock();
      return null;
    });
  }, []);

  const setUnlockedKeyHandle = useCallback(
    (handle: VaultKeyHandle): void => {
      if (!isRegularUser || !user) {
        handle.lock();
        return;
      }
      const ownerId = user.id;
      setHeldEntry((prev) => {
        if (prev && prev.handle.handleId !== handle.handleId) {
          prev.handle.lock();
        }
        return { userId: ownerId, handle };
      });
    },
    [isRegularUser, user],
  );

  useEffect(() => {
    if (!heldEntry) {
      return;
    }
    if (!isRegularUser || !user || heldEntry.userId !== user.id) {
      heldEntry.handle.lock();
    }
    return () => {
      heldEntry.handle.lock();
    };
  }, [heldEntry, isRegularUser, user]);

  const vaultState: VaultOperationalState = useMemo(() => {
    if (!isRegularUser || !user) {
      return 'locked';
    }
    if (!user.has_vault) {
      return 'uninitialized';
    }
    return activeKeyHandle?.isUnlocked() ? 'unlocked' : 'locked';
  }, [isRegularUser, user, activeKeyHandle]);

  const value = useMemo<VaultStateContextValue>(
    () => ({
      vaultState,
      isApplicable: isRegularUser,
      keyHandle: activeKeyHandle,
      lockVault,
      setUnlockedKeyHandle,
    }),
    [vaultState, isRegularUser, activeKeyHandle, lockVault, setUnlockedKeyHandle],
  );

  return (
    <VaultStateContext.Provider value={value}>
      <VaultSessionProvider kdfWorkerFactory={kdfWorkerFactory}>{children}</VaultSessionProvider>
    </VaultStateContext.Provider>
  );
}
