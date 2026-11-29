import { useContext } from 'react';

import {
  VaultStateContext,
  type VaultStateContextValue,
} from '@/app/providers/vault-state-context';

/** Access non-secret in-memory Vault State boundary. */
export function useVaultState(): VaultStateContextValue {
  const ctx = useContext(VaultStateContext);
  if (!ctx) {
    throw new Error('useVaultState must be used within a VaultStateProvider');
  }
  return ctx;
}
