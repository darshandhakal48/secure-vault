import { createContext } from 'react';

import type { ApiClientError, MeResponse } from '@/lib/api';

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated';

export type AuthSessionNotice = 'expired' | 'signed_out' | 'password_changed' | 'session_revoked';

export interface AuthContextValue {
  readonly status: AuthStatus;
  readonly user: MeResponse | null;
  readonly error: ApiClientError | null;
  readonly sessionNotice: AuthSessionNotice | null;
  readonly isAuthenticated: boolean;
  readonly isLoading: boolean;
  readonly refreshSession: () => Promise<MeResponse | null>;
  readonly logout: () => Promise<void>;
  readonly clearAuthError: () => void;
  readonly clearSessionNotice: () => void;
  readonly clearSessionLocally: (notice?: AuthSessionNotice) => void;
}

export const AuthContext = createContext<AuthContextValue | null>(null);
