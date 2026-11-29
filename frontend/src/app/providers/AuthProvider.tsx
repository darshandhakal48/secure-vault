import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';

import {
  authApi,
  clearCsrfCache,
  normalizeApiError,
  subscribeUnauthorized,
  type ApiClientError,
  type MeResponse,
} from '@/lib/api';

import {
  AuthContext,
  type AuthContextValue,
  type AuthSessionNotice,
  type AuthStatus,
} from './auth-context';

export interface AuthProviderProps {
  readonly children: ReactNode;
  readonly initialUser?: MeResponse | null | undefined;
}

/**
 * Centralized server-backed authentication state provider.
 * Never persists JWTs, passwords, or auth flags to browser storage.
 */
export function AuthProvider({ children, initialUser }: AuthProviderProps) {
  const hasPresetUser = initialUser !== undefined;
  const [status, setStatus] = useState<AuthStatus>(() => {
    if (!hasPresetUser) {
      return 'loading';
    }
    return initialUser ? 'authenticated' : 'unauthenticated';
  });
  const [user, setUser] = useState<MeResponse | null>(() => initialUser ?? null);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [sessionNotice, setSessionNotice] = useState<AuthSessionNotice | null>(null);

  const refreshSession = useCallback(async (): Promise<MeResponse | null> => {
    try {
      const me = await authApi.getMe({ skipUnauthorizedCallback: true });
      setUser(me);
      setStatus('authenticated');
      setError(null);
      setSessionNotice(null);
      return me;
    } catch (err) {
      const normalized = normalizeApiError(err);
      if (normalized.code === 'ABORT_ERROR') {
        return null;
      }
      setUser(null);
      setStatus('unauthenticated');
      setError(normalized.isUnauthorized ? null : normalized);
      return null;
    }
  }, []);

  useEffect(() => {
    if (hasPresetUser) {
      return;
    }

    const controller = new AbortController();
    let active = true;

    void authApi
      .getMe({
        signal: controller.signal,
        skipUnauthorizedCallback: true,
      })
      .then((me) => {
        if (!active) {
          return;
        }
        setUser(me);
        setStatus('authenticated');
        setError(null);
        setSessionNotice(null);
      })
      .catch((err: unknown) => {
        if (!active) {
          return;
        }
        const normalized = normalizeApiError(err);
        if (normalized.code === 'ABORT_ERROR') {
          return;
        }
        setUser(null);
        setStatus('unauthenticated');
        setError(normalized.isUnauthorized ? null : normalized);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [hasPresetUser]);

  useEffect(() => {
    return subscribeUnauthorized(() => {
      setUser(null);
      setStatus('unauthenticated');
      setError(null);
      setSessionNotice('expired');
      clearCsrfCache();
    });
  }, []);

  const clearSessionLocally = useCallback((notice?: AuthSessionNotice): void => {
    clearCsrfCache();
    setUser(null);
    setStatus('unauthenticated');
    setError(null);
    setSessionNotice(notice ?? null);
  }, []);

  const logout = useCallback(async (): Promise<void> => {
    try {
      await authApi.logout({ skipUnauthorizedCallback: true });
    } catch (err) {
      const normalized = normalizeApiError(err);
      if (!normalized.isUnauthorized) {
        setError(normalized);
      }
    } finally {
      clearCsrfCache();
      setUser(null);
      setStatus('unauthenticated');
      setSessionNotice('signed_out');
    }
  }, []);

  const clearAuthError = useCallback((): void => {
    setError(null);
  }, []);

  const clearSessionNotice = useCallback((): void => {
    setSessionNotice(null);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      error,
      sessionNotice,
      isAuthenticated: status === 'authenticated' && user !== null,
      isLoading: status === 'loading',
      refreshSession,
      logout,
      clearAuthError,
      clearSessionNotice,
      clearSessionLocally,
    }),
    [
      status,
      user,
      error,
      sessionNotice,
      refreshSession,
      logout,
      clearAuthError,
      clearSessionNotice,
      clearSessionLocally,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
