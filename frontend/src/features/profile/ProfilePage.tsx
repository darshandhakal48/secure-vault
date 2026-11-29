import { KeyRound, Laptop, RefreshCw, Shield, Trash2, UserCheck } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';

import { useAuth, useVaultSession, useVaultState } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { EmptyState, ErrorState, notify, SectionLoadingState } from '@/components/feedback';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useDocumentTitle } from '@/hooks';
import {
  authApi,
  normalizeApiError,
  vaultApi,
  type ApiClientError,
  type SessionSummaryDto,
  type VaultDto,
} from '@/lib/api';
import { formatTimestamp } from '@/lib/date';

/** Verified Account details, non-secret Vault metadata summary, and Session management (`/app/profile`). */
export function ProfilePage() {
  useDocumentTitle('Account Profile');
  const navigate = useNavigate();
  const { user, clearSessionLocally } = useAuth();
  const { vaultState } = useVaultState();
  const { lockVault } = useVaultSession();

  const [sessionsState, setSessionsState] = useState<{
    readonly list: readonly SessionSummaryDto[];
    readonly loadedAtMs: number;
  }>({ list: [], loadedAtMs: 0 });
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState<ApiClientError | null>(null);
  const [sessionsReloadNonce, setSessionsReloadNonce] = useState(0);
  const [vaultInfo, setVaultInfo] = useState<VaultDto | null>(null);
  const [sessionToRevoke, setSessionToRevoke] = useState<SessionSummaryDto | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const requestSessionsReload = useCallback((): void => {
    setSessionsLoading(true);
    setSessionsError(null);
    setSessionsReloadNonce((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let active = true;
    void authApi
      .listSessions()
      .then((res) => {
        if (!active) return;
        setSessionsState({ list: res.sessions, loadedAtMs: Date.now() });
        setSessionsError(null);
        setSessionsLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setSessionsError(normalizeApiError(err));
        setSessionsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [sessionsReloadNonce]);

  useEffect(() => {
    if (!user?.has_vault || user.role !== 'user') {
      return;
    }
    let active = true;
    void vaultApi
      .getVault()
      .then((dto) => {
        if (active) setVaultInfo(dto);
      })
      .catch(() => {
        if (active) setVaultInfo(null);
      });
    return () => {
      active = false;
    };
  }, [user?.has_vault, user?.role]);

  const displayedVaultInfo = user?.has_vault && user.role === 'user' ? vaultInfo : null;

  const handleConfirmRevoke = async (): Promise<void> => {
    if (!sessionToRevoke) {
      return;
    }
    const target = sessionToRevoke;
    setRevokingId(target.id);
    try {
      const outcome = await authApi.revokeSession(target.id);
      if (outcome.is_current) {
        lockVault();
        clearSessionLocally('session_revoked');
        notify.info('Current Session revoked', {
          description: 'Please sign in again to start a new Session.',
        });
        void navigate(APP_ROUTES.login, { replace: true });
        return;
      }

      notify.success('Session revoked');
      requestSessionsReload();
    } catch (err) {
      const normalized = normalizeApiError(err);
      notify.error('Unable to revoke Session', {
        description: normalized.message,
      });
    } finally {
      setRevokingId(null);
      setSessionToRevoke(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <UserCheck className="size-4 text-primary" aria-hidden="true" />
              <CardTitle className="text-base">Account Metadata</CardTitle>
            </div>
            <CardDescription>
              Server-verified Account details (`GET /api/v1/auth/me`).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Account Email</span>
              <span className="font-medium text-foreground">{user?.email}</span>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Role</span>
              <Badge variant="neutral">
                {user?.role === 'admin' ? 'Administrator' : 'Regular User'}
              </Badge>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Account Status</span>
              <Badge variant={user?.status === 'active' ? 'success' : 'destructive'}>
                {user?.status ?? 'active'}
              </Badge>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Registered</span>
              <span className="text-foreground">
                {user?.created_at ? formatTimestamp(user.created_at) : '—'}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              <CardTitle className="text-base">Vault Metadata Summary</CardTitle>
            </div>
            <CardDescription>
              Non-secret cryptographic parameters only — never exposes Master Passwords or keys.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Vault State</span>
              <Badge
                variant={
                  vaultState === 'unlocked'
                    ? 'success'
                    : vaultState === 'uninitialized'
                      ? 'warning'
                      : 'neutral'
                }
              >
                {vaultState}
              </Badge>
            </div>

            {displayedVaultInfo ? (
              <>
                <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-2">
                  <span className="text-muted-foreground">Key Derivation</span>
                  <span className="font-mono text-xs text-foreground">
                    {displayedVaultInfo.kdf_algorithm} ({displayedVaultInfo.kdf_params.memory_kib}{' '}
                    KiB, t={displayedVaultInfo.kdf_params.iterations}, p=
                    {displayedVaultInfo.kdf_params.parallelism})
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-2">
                  <span className="text-muted-foreground">Encryption Cipher</span>
                  <span className="font-mono text-xs text-foreground">
                    {displayedVaultInfo.encryption_algorithm} (key v{displayedVaultInfo.key_version}
                    )
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">Last Vault Metadata Update</span>
                  <span className="text-foreground">
                    {formatTimestamp(displayedVaultInfo.updated_at)}
                  </span>
                </div>
              </>
            ) : (
              <div className="rounded-lg border border-border bg-surface p-3 text-xs text-muted-foreground">
                {user?.has_vault ? (
                  'Vault metadata is loading or temporarily unavailable.'
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span>No personal Vault has been initialized yet.</span>
                    <Button asChild size="sm" variant="outline">
                      <Link to={APP_ROUTES.appOverview}>Initialize Vault</Link>
                    </Button>
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Laptop className="size-4 text-primary" aria-hidden="true" />
              <CardTitle className="text-base">Active &amp; Recent Sessions</CardTitle>
            </div>
            <CardDescription className="mt-1">
              Revoking a Session invalidates its server record immediately. Revoking your current
              Session signs you out cleanly.
            </CardDescription>
          </div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={sessionsLoading}
            onClick={requestSessionsReload}
          >
            <RefreshCw className="size-3.5" aria-hidden="true" />
            Refresh
          </Button>
        </CardHeader>

        <CardContent>
          {sessionsLoading ? (
            <SectionLoadingState label="Loading Sessions…" />
          ) : sessionsError ? (
            <ErrorState
              kind={sessionsError.isNetwork ? 'network' : 'generic'}
              message={sessionsError.message}
              requestId={sessionsError.requestId}
              onRetry={requestSessionsReload}
            />
          ) : sessionsState.list.length === 0 ? (
            <EmptyState
              icon={<Shield className="size-5 text-muted-foreground" aria-hidden="true" />}
              title="No Sessions returned"
              description="Server Session records will appear here."
            />
          ) : (
            <div className="divide-y divide-border/60 rounded-xl border border-border bg-surface/40">
              {sessionsState.list.map((sess) => {
                const isRevoked = Boolean(sess.revoked_at);
                const isExpired = new Date(sess.expires_at).getTime() <= sessionsState.loadedAtMs;

                return (
                  <div
                    key={sess.id}
                    className="flex flex-col gap-3 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs text-foreground">{sess.id}</span>
                        {sess.is_current ? <Badge variant="info">Current Session</Badge> : null}
                        {isRevoked ? (
                          <Badge variant="destructive">Revoked</Badge>
                        ) : isExpired ? (
                          <Badge variant="neutral">Expired</Badge>
                        ) : (
                          <Badge variant="success">Active</Badge>
                        )}
                      </div>
                      <p className="text-xs text-muted-foreground">
                        Created {formatTimestamp(sess.created_at)} • Expires{' '}
                        {formatTimestamp(sess.expires_at)}
                        {sess.revoked_at ? ` • Revoked ${formatTimestamp(sess.revoked_at)}` : ''}
                      </p>
                    </div>

                    {!isRevoked && !isExpired ? (
                      <Button
                        type="button"
                        size="sm"
                        variant={sess.is_current ? 'destructive' : 'outline'}
                        disabled={revokingId === sess.id}
                        onClick={() => setSessionToRevoke(sess)}
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        {sess.is_current ? 'Revoke Current & Sign Out' : 'Revoke Session'}
                      </Button>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <AlertDialog
        open={sessionToRevoke !== null}
        onOpenChange={(open) => {
          if (!open) setSessionToRevoke(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {sessionToRevoke?.is_current ? 'Revoke Current Session?' : 'Revoke Session?'}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {sessionToRevoke?.is_current
                ? 'Revoking your current Session immediately signs you out and locks your Vault in this browser.'
                : `Session ${sessionToRevoke?.id ?? ''} will no longer be accepted by the backend.`}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                void handleConfirmRevoke();
              }}
            >
              Revoke Session
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default ProfilePage;
