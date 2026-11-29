import { useContext } from 'react';

import { AuthContext, type AuthContextValue } from '@/app/providers/auth-context';

/** Access centralized server-verified Session authentication state. */
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
