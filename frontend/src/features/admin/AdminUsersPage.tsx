import { ChevronLeft, ChevronRight, RefreshCw, Search, ShieldCheck, UserX } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import { useAuth } from '@/app/providers';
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
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useDocumentTitle } from '@/hooks';
import {
  adminApi,
  normalizeApiError,
  type AdminUserSummaryDto,
  type ApiClientError,
  type UserStatus,
} from '@/lib/api';
import { formatTimestamp } from '@/lib/date';

const USERS_PAGE_SIZE = 25;

type StatusFilter = 'all' | UserStatus;

/**
 * Administrator User Accounts console (`/admin/users`): search/filter Accounts cleanly
 * and activate/deactivate target Users with atomic session revocation.
 */
export function AdminUsersPage() {
  useDocumentTitle('User Accounts');
  const { user: currentAdmin } = useAuth();

  const [searchInput, setSearchInput] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [offset, setOffset] = useState(0);

  const [users, setUsers] = useState<readonly AdminUserSummaryDto[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const [pendingTarget, setPendingTarget] = useState<{
    readonly target: AdminUserSummaryDto;
    readonly nextStatus: UserStatus;
  } | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const triggerReload = useCallback((nextOffset?: number): void => {
    setLoading(true);
    setError(null);
    if (nextOffset !== undefined) {
      setOffset(nextOffset);
    }
    setReloadNonce((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let active = true;
    void adminApi
      .listUsers({
        query: {
          search: appliedSearch || undefined,
          status: statusFilter === 'all' ? undefined : statusFilter,
          limit: USERS_PAGE_SIZE,
          offset,
        },
      })
      .then((res) => {
        if (!active) return;
        setUsers(res.users);
        setTotal(res.total);
        setError(null);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(normalizeApiError(err));
        setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [appliedSearch, statusFilter, offset, reloadNonce]);

  const handleSearchSubmit = (event: React.FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setAppliedSearch(searchInput.trim());
    triggerReload(0);
  };

  const handleConfirmStatusChange = async (): Promise<void> => {
    if (!pendingTarget) {
      return;
    }
    const { target, nextStatus } = pendingTarget;
    setUpdatingId(target.id);
    try {
      const updated = await adminApi.updateUserStatus(target.id, { status: nextStatus });
      notify.success(`Account ${nextStatus === 'inactive' ? 'deactivated' : 'activated'}`, {
        description:
          nextStatus === 'inactive'
            ? `${updated.email} is now inactive (${updated.revoked_sessions} session(s) revoked).`
            : `${updated.email} has been re-activated and may sign in again.`,
      });
      setPendingTarget(null);
      triggerReload();
    } catch (err) {
      const apiErr = normalizeApiError(err);
      notify.error('Status update failed', { description: apiErr.message });
    } finally {
      setUpdatingId(null);
    }
  };

  const startIndex = total === 0 ? 0 : offset + 1;
  const endIndex = Math.min(offset + users.length, total);
  const canPrev = offset > 0 && !loading;
  const canNext = offset + USERS_PAGE_SIZE < total && !loading;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>User Account Directory</CardTitle>
          <CardDescription>
            Non-sensitive Account metadata only (password hashes and Vault contents are never
            exposed). Deactivating an account immediately revokes all of its active Sessions.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            onSubmit={handleSearchSubmit}
            className="flex flex-wrap items-center gap-3 rounded-xl border border-border bg-card/60 p-3"
          >
            <div className="relative min-w-56 flex-1">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search by email address…"
                aria-label="Search accounts by email"
                className="pl-9"
              />
            </div>

            <Select
              value={statusFilter}
              onValueChange={(next) => {
                setStatusFilter(next as StatusFilter);
                triggerReload(0);
              }}
            >
              <SelectTrigger className="w-40" aria-label="Filter account status">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Statuses</SelectItem>
                <SelectItem value="active">Active Only</SelectItem>
                <SelectItem value="inactive">Inactive Only</SelectItem>
              </SelectContent>
            </Select>

            <Button type="submit" size="sm" disabled={loading}>
              Apply
            </Button>

            {appliedSearch || statusFilter !== 'all' ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSearchInput('');
                  setAppliedSearch('');
                  setStatusFilter('all');
                  triggerReload(0);
                }}
              >
                Reset
              </Button>
            ) : null}

            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading}
              onClick={() => triggerReload()}
            >
              <RefreshCw className="size-3.5" aria-hidden="true" />
              Refresh
            </Button>
          </form>

          {loading ? (
            <SectionLoadingState label="Loading user accounts…" />
          ) : error ? (
            <ErrorState
              kind="page"
              title="Unable to load User Accounts"
              message={error.message}
              requestId={error.requestId}
              onRetry={() => triggerReload()}
            />
          ) : users.length === 0 ? (
            <EmptyState
              title="No matching User Accounts"
              description="Try clearing your search query or account status filter."
            />
          ) : (
            <div className="space-y-2.5">
              {users.map((entry) => {
                const isSelf = currentAdmin?.id === entry.id;
                const nextStatus: UserStatus = entry.status === 'active' ? 'inactive' : 'active';
                return (
                  <div
                    key={entry.id}
                    data-testid={`admin-user-row-${entry.email}`}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface px-4 py-3 text-sm"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-semibold text-foreground">
                          {entry.email}
                        </span>
                        <Badge variant={entry.role === 'admin' ? 'info' : 'neutral'}>
                          {entry.role === 'admin' ? 'Administrator' : 'Regular User'}
                        </Badge>
                        <Badge variant={entry.status === 'active' ? 'success' : 'warning'}>
                          {entry.status}
                        </Badge>
                        {entry.role === 'user' ? (
                          <Badge variant="outline">
                            {entry.has_vault ? 'Vault initialized' : 'No Vault'}
                          </Badge>
                        ) : null}
                      </div>
                      <p className="text-xs text-muted-foreground">
                        ID: <span className="font-mono">{entry.id}</span> • Joined{' '}
                        {formatTimestamp(entry.created_at)}
                      </p>
                    </div>

                    <div className="flex items-center gap-2">
                      {isSelf ? (
                        <Badge variant="neutral">Current Admin (protected)</Badge>
                      ) : (
                        <Button
                          type="button"
                          size="sm"
                          variant={entry.status === 'active' ? 'destructive' : 'outline'}
                          disabled={updatingId === entry.id}
                          onClick={() => setPendingTarget({ target: entry, nextStatus })}
                        >
                          {entry.status === 'active' ? (
                            <>
                              <UserX className="size-3.5" aria-hidden="true" />
                              Deactivate
                            </>
                          ) : (
                            <>
                              <ShieldCheck className="size-3.5" aria-hidden="true" />
                              Activate
                            </>
                          )}
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {total > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs text-muted-foreground">
              <span>
                Showing {startIndex}–{endIndex} of {total} Accounts
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!canPrev}
                  onClick={() => triggerReload(Math.max(0, offset - USERS_PAGE_SIZE))}
                >
                  <ChevronLeft className="size-3.5" aria-hidden="true" />
                  Previous
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!canNext}
                  onClick={() => triggerReload(offset + USERS_PAGE_SIZE)}
                >
                  Next
                  <ChevronRight className="size-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <AlertDialog
        open={Boolean(pendingTarget)}
        onOpenChange={(open) => {
          if (!open) setPendingTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingTarget?.nextStatus === 'inactive'
                ? 'Deactivate User Account?'
                : 'Reactivate User Account?'}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {pendingTarget?.nextStatus === 'inactive'
                ? `Deactivating ${pendingTarget.target.email} blocks future logins and immediately revokes all of their active Sessions.`
                : `Reactivating ${pendingTarget?.target.email ?? ''} restores sign-in capability without altering encrypted Vault items.`}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                void handleConfirmStatusChange();
              }}
            >
              {pendingTarget?.nextStatus === 'inactive'
                ? 'Confirm Deactivation'
                : 'Confirm Activation'}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default AdminUsersPage;
