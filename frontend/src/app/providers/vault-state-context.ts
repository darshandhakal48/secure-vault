import { createContext } from 'react';

import type { VaultKeyHandle } from '@/lib/crypto';

/** Canonical operational Vault State defined in `GLOSSARY.md`. */
export type VaultOperationalState = 'uninitialized' | 'locked' | 'unlocked';

export interface VaultStateContextValue {
  readonly vaultState: VaultOperationalState;
  readonly isApplicable: boolean;
  readonly keyHandle: VaultKeyHandle | null;
  readonly lockVault: () => void;
  readonly setUnlockedKeyHandle: (handle: VaultKeyHandle) => void;
}

export const VaultStateContext = createContext<VaultStateContextValue | null>(null);
