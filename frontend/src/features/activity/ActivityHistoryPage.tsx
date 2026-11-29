import {
  ChevronLeft,
  ChevronRight,
  History,
  RefreshCw,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import { EmptyState, ErrorState, SectionLoadingState } from '@/components/feedback';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useDocumentTitle } from '@/hooks';
import {
  activityApi,
  normalizeApiError,
  type ActivityEventDto,
  type ApiClientError,
} from '@/lib/api';
import { formatTimestamp } from '@/lib/date';

const ACTIVITY_PAGE_SIZE = 25;

const EVENT_LABELS: Record<string, string> = {
  user_registered: 'Account Registered',
  login_success: 'Signed In',
  login_failed: 'Failed Sign-In Attempt',
  logout: 'Signed Out',
  session_revoked: 'Session Revoked',
  account_password_changed: 'Account Password Changed',
  admin_user_status_changed: 'Account Status Updated by Administrator',
  vault_initialized: 'Vault Initialized',
  vault_item_created: 'Vault Item Created',
  vault_item_updated: 'Vault Item Updated',
  vault_item_deleted: 'Vault Item Deleted',
  vault_reencrypted: 'Master Password Rotated (Vault Re-Encrypted)',
  vault_unlocked: 'Vault Unlocked in Browser',
  vault_locked_manual: 'Vault Locked Manually',
  vault_locked_auto: 'Vault Auto-Locked (Inactivity)',
};

function formatMetadataSummary(metadata: Record<string, unknown>): string | null {
  const entries = Object.entries(metadata).filter(
    ([, val]) => typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean',
  );
  if (entries.length === 0) {
    return null;
  }
  return entries.map(([key, val]) => `${key}: ${String(val)}`).join(' • ');
}

/**
 * Personal Activity History timeline (`/app/activity`) clearly distinguishing
 * `server_verified` Audit Events from allowlisted `client_reported` lock/unlock telemetry (ADR-0003).
 */
export function ActivityHistoryPage() {
  useDocumentTitle('Activity History');

  const [offset, setOffset] = useState(0);
  const [events, setEvents] = useState<readonly ActivityEventDto[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const requestPage = useCallback((nextOffset: number): void => {
    setLoading(true);
    setError(null);
    setOffset(nextOffset);
    setReloadNonce((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let active = true;
    void activityApi
      .listActivity({
        query: { limit: ACTIVITY_PAGE_SIZE, offset },
      })
      .then((res) => {
        if (!active) return;
        setEvents(res.events);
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
  }, [offset, reloadNonce]);

  const currentPage = Math.floor(offset / ACTIVITY_PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(total / ACTIVITY_PAGE_SIZE));

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <History className="size-4 text-primary" aria-hidden="true" />
              <CardTitle className="text-base">Personal Audit &amp; Telemetry Log</CardTitle>
            </div>
            <CardDescription className="mt-1">
              Server-verified authentication/Vault mutations alongside clearly labeled unverified
              browser lock/unlock notices (ADR-0003).
            </CardDescription>
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={loading}
            onClick={() => requestPage(offset)}
          >
            <RefreshCw className="size-3.5" aria-hidden="true" />
            Refresh
          </Button>
        </CardHeader>

        <CardContent className="space-y-4">
          {loading ? (
            <SectionLoadingState label="Loading Activity History…" />
          ) : error ? (
            <ErrorState
              kind={error.isNetwork ? 'network' : 'generic'}
              message={error.message}
              requestId={error.requestId}
              onRetry={() => requestPage(offset)}
            />
          ) : events.length === 0 ? (
            <EmptyState
              icon={<History className="size-5 text-muted-foreground" aria-hidden="true" />}
              title="No Activity Events recorded yet"
              description="Authentication, Session, Vault, and lock/unlock events for your Account will appear here."
            />
          ) : (
            <>
              <div className="divide-y divide-border/60 rounded-xl border border-border bg-surface/40">
                {events.map((event) => {
                  const isClientReported = event.event_source === 'client_reported';
                  const title = EVENT_LABELS[event.event_type] ?? event.event_type;
                  const metaText = formatMetadataSummary(event.metadata);

                  return (
                    <div
                      key={event.id}
                      className="flex flex-col gap-2 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium text-foreground">{title}</span>
                          {isClientReported ? (
                            <Badge variant="warning">
                              <Smartphone className="size-3" aria-hidden="true" />
                              Client Reported (Unverified)
                            </Badge>
                          ) : (
                            <Badge variant="info">
                              <ShieldCheck className="size-3" aria-hidden="true" />
                              Server Verified
                            </Badge>
                          )}
                        </div>
                        <p className="text-xs text-muted-foreground">
                          <span className="font-mono">{event.event_type}</span>
                          {metaText ? ` • ${metaText}` : ''}
                        </p>
                      </div>

                      <span className="shrink-0 text-xs text-muted-foreground">
                        {formatTimestamp(event.created_at)}
                      </span>
                    </div>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs text-muted-foreground">
                <span>
                  Page {currentPage} of {totalPages} ({total} total events)
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={offset === 0}
                    onClick={() => requestPage(Math.max(0, offset - ACTIVITY_PAGE_SIZE))}
                  >
                    <ChevronLeft className="size-3.5" aria-hidden="true" />
                    Previous
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={offset + ACTIVITY_PAGE_SIZE >= total}
                    onClick={() => requestPage(offset + ACTIVITY_PAGE_SIZE)}
                  >
                    Next
                    <ChevronRight className="size-3.5" aria-hidden="true" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export default ActivityHistoryPage;
