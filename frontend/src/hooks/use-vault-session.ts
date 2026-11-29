import { useContext } from 'react';

import {
  VaultSessionContext,
  type VaultSessionContextValue,
} from '@/app/providers/vault-session-context';

/** Access in-memory unlocked Vault session state and CRUD/crypto actions. */
export function useVaultSession(): VaultSessionContextValue {
  const ctx = useContext(VaultSessionContext);
  if (!ctx) {
    throw new Error('useVaultSession must be used within a VaultSessionProvider');
  }
  return ctx;
}
