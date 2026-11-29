import { ChevronLeft, ChevronRight, RefreshCw, ShieldCheck } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import { EmptyState, ErrorState, SectionLoadingState } from '@/components/feedback';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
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
  type AdminSecurityEventDto,
  type ApiClientError,
} from '@/lib/api';
import { formatTimestamp } from '@/lib/date';

const SECURITY_EVENTS_PAGE_SIZE = 25;

const EVENT_TYPE_OPTIONS = [
  { value: 'all', label: 'All Server Events' },
  { value: 'login_success', label: 'Signed In (login_success)' },
  { value: 'login_failed', label: 'Failed Sign-In (login_failed)' },
  { value: 'user_registered', label: 'Registered (user_registered)' },
  { value: 'logout', label: 'Signed Out (logout)' },
  { value: 'session_revoked', label: 'Session Revoked (session_revoked)' },
  { value: 'account_password_changed', label: 'Account Password Changed' },
  { value: 'admin_user_status_changed', label: 'Admin Status Changed' },
  { value: 'vault_initialized', label: 'Vault Initialized' },
  { value: 'vault_item_created', label: 'Vault Item Created' },
  { value: 'vault_item_updated', label: 'Vault Item Updated' },
  { value: 'vault_item_deleted', label: 'Vault Item Deleted' },
  { value: 'vault_reencrypted', label: 'Master Password Rotated' },
  { value: 'rate_limited', label: 'Rate Limited (rate_limited)' },
] as const;

function summarizeEventMetadata(metadata: Record<string, unknown>): string | null {
  const entries = Object.entries(metadata).filter(
    ([, val]) => typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean',
  );
  if (entries.length === 0) {
    return null;
  }
  return entries.map(([key, val]) => `${key}: ${String(val)}`).join(' • ');
}

/**
 * Administrator Security Events feed (`/admin/security-events`): displays strictly
 * `server_verified` audit events (`client_reported` lock/unlock telemetry excluded per ADR-0003).
 */
export function AdminSecurityEventsPage() {
  useDocumentTitle('Security Events');

  const [eventTypeFilter, setEventTypeFilter] = useState('all');
  const [offset, setOffset] = useState(0);
  const [events, setEvents] = useState<readonly AdminSecurityEventDto[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const requestReload = useCallback((nextOffset?: number): void => {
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
      .listSecurityEvents({
        query: {
          event_type: eventTypeFilter === 'all' ? undefined : eventTypeFilter,
          limit: SECURITY_EVENTS_PAGE_SIZE,
          offset,
        },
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
  }, [eventTypeFilter, offset, reloadNonce]);

  const startIndex = total === 0 ? 0 : offset + 1;
  const endIndex = Math.min(offset + events.length, total);
  const canPrev = offset > 0 && !loading;
  const canNext = offset + SECURITY_EVENTS_PAGE_SIZE < total && !loading;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>System Security Events</CardTitle>
            <CardDescription>
              Displays strictly <span className="font-medium text-foreground">server_verified</span>{' '}
              audit events. Client-reported lock/unlock notices are excluded per ADR-0003, and zero
              Credential content is recorded.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={eventTypeFilter}
              onValueChange={(next) => {
                setEventTypeFilter(next);
                requestReload(0);
              }}
            >
              <SelectTrigger className="w-60" aria-label="Filter security event type">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {EVENT_TYPE_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading}
              onClick={() => requestReload()}
            >
              <RefreshCw className="size-3.5" aria-hidden="true" />
              Refresh
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {loading ? (
            <SectionLoadingState label="Loading security events…" />
          ) : error ? (
            <ErrorState
              kind="page"
              title="Unable to load Security Events"
              message={error.message}
              requestId={error.requestId}
              onRetry={() => requestReload()}
            />
          ) : events.length === 0 ? (
            <EmptyState
              title="No matching Security Events"
              description="No server-verified Audit Events matched your selected filter."
            />
          ) : (
            <div className="space-y-2.5">
              {events.map((event) => {
                const metadataText = summarizeEventMetadata(event.metadata);
                return (
                  <div
                    key={event.id}
                    className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-border bg-surface px-4 py-3 text-sm"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-foreground">
                          {event.event_type}
                        </span>
                        <Badge variant="success">
                          <ShieldCheck className="size-3" aria-hidden="true" />
                          server_verified
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        User:{' '}
                        <span className="font-mono">
                          {event.user_id ?? 'anonymous / unresolved'}
                        </span>
                        {event.ip_address ? ` • IP: ${event.ip_address}` : ''}
                      </p>
                      {metadataText ? (
                        <p className="font-mono text-xs text-muted-foreground">{metadataText}</p>
                      ) : null}
                    </div>
                    <span className="text-xs text-muted-foreground">
                      {formatTimestamp(event.created_at)}
                    </span>
                  </div>
                );
              })}
            </div>
          )}

          {total > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs text-muted-foreground">
              <span>
                Showing {startIndex}–{endIndex} of {total} Events
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!canPrev}
                  onClick={() => requestReload(Math.max(0, offset - SECURITY_EVENTS_PAGE_SIZE))}
                >
                  <ChevronLeft className="size-3.5" aria-hidden="true" />
                  Previous
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!canNext}
                  onClick={() => requestReload(offset + SECURITY_EVENTS_PAGE_SIZE)}
                >
                  Next
                  <ChevronRight className="size-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

export default AdminSecurityEventsPage;
