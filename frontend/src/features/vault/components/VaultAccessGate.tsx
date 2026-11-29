import type { ReactNode } from 'react';

import { useVaultState } from '@/app/providers';

import { VaultInitCard } from './VaultInitCard';
import { VaultUnlockCard } from './VaultUnlockCard';

export interface VaultAccessGateProps {
  readonly children: ReactNode;
}

/**
 * Ensures Regular User views requiring decrypted Credentials cleanly route through
 * Vault Initialization (`uninitialized`) or Master Password Unlock (`locked`).
 */
export function VaultAccessGate({ children }: VaultAccessGateProps) {
  const { vaultState } = useVaultState();

  if (vaultState === 'uninitialized') {
    return <VaultInitCard />;
  }

  if (vaultState === 'locked') {
    return <VaultUnlockCard />;
  }

  return <>{children}</>;
}
