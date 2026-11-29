import {
  Activity,
  AlertTriangle,
  ArrowRight,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  UserCheck,
  UserX,
  Users,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { APP_ROUTES } from '@/app/router/route-config';
import { ErrorState, SectionLoadingState } from '@/components/feedback';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useDocumentTitle } from '@/hooks';
import {
  adminApi,
  normalizeApiError,
  type AdminDashboardResponse,
  type ApiClientError,
} from '@/lib/api';

/**
 * Administrator Overview (`/admin`): displays non-sensitive system aggregates strictly isolated
 * from personal Vaults and Credential contents per ADR-0002.
 */
export function AdminDashboardPage() {
  useDocumentTitle('Admin Overview');

  const [metrics, setMetrics] = useState<AdminDashboardResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiClientError | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const requestReload = useCallback((): void => {
    setLoading(true);
    setError(null);
    setReloadNonce((prev) => prev + 1);
  }, []);

  useEffect(() => {
    let active = true;
    void adminApi
      .getDashboard()
      .then((res) => {
        if (!active) return;
        setMetrics(res);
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
  }, [reloadNonce]);

  if (loading) {
    return <SectionLoadingState label="Loading system overview…" />;
  }

  if (error || !metrics) {
    return (
      <ErrorState
        kind="page"
        title="Unable to load Administrator overview"
        message={error?.message ?? 'Could not fetch aggregate system counts.'}
        requestId={error?.requestId}
        onRetry={requestReload}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-info/35 bg-info/10 px-4 py-3 text-xs text-blue-100">
        <div className="flex items-start gap-2.5">
          <Shield className="mt-0.5 size-4 shrink-0 text-blue-300" aria-hidden="true" />
          <div>
            <p className="font-semibold text-foreground">
              Zero-Knowledge Governance Boundary (ADR-0002)
            </p>
            <p className="text-muted-foreground">
              Administrators cannot initialize a Vault or read Vault Item ciphertexts/plaintexts.
              Metrics below reflect aggregate PostgreSQL metadata and server-verified logs only.
            </p>
          </div>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={requestReload}>
          <RefreshCw className="size-3.5" aria-hidden="true" />
          Refresh
        </Button>
      </div>

      <section
        aria-label="System aggregate counts"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Total Accounts</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span data-testid="admin-metric-total-users">{metrics.total_users}</span>
              <Users className="size-4 text-primary" aria-hidden="true" />
            </CardTitle>
          </CardHeader>
          <CardContent className="flex items-center gap-2 pt-0 text-xs text-muted-foreground">
            <Badge variant="success">
              <UserCheck className="size-3" aria-hidden="true" />
              {metrics.active_users} active
            </Badge>
            <Badge variant="neutral">
              <UserX className="size-3" aria-hidden="true" />
              {metrics.inactive_users} inactive
            </Badge>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Initialized Vaults</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span data-testid="admin-metric-vaults">{metrics.initialized_vaults}</span>
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-xs text-muted-foreground">
            {metrics.total_vault_items} opaque encrypted Vault Items persisted
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Failed Sign-Ins (24h)</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span data-testid="admin-metric-failed-logins">{metrics.failed_logins_24h}</span>
              <AlertTriangle
                className={
                  metrics.failed_logins_24h > 0
                    ? 'size-4 text-amber-400'
                    : 'size-4 text-muted-foreground'
                }
                aria-hidden="true"
              />
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-xs text-muted-foreground">
            Server-verified authentication rejections in the last 24 hours
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Rate-Limit Triggers (24h)</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span data-testid="admin-metric-rate-limits">{metrics.rate_limit_events_24h}</span>
              <ShieldAlert className="size-4 text-muted-foreground" aria-hidden="true" />
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-xs text-muted-foreground">
            Server-recorded `rate_limited` audit entries in the last 24 hours
          </CardContent>
        </Card>
      </section>

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Account Lifecycle Governance</CardTitle>
            <CardDescription>
              Inspect registered accounts by email or status and deactivate compromised accounts to
              revoke active sessions immediately.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button asChild size="sm">
              <Link to={APP_ROUTES.adminUsers}>
                Manage User Accounts
                <ArrowRight className="size-4" aria-hidden="true" />
              </Link>
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Server-Verified Security Events</CardTitle>
            <CardDescription>
              Review system authentication, session revocation, and administrative status actions
              with zero client-reported noise or Credential content.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button asChild size="sm" variant="outline">
              <Link to={APP_ROUTES.adminSecurityEvents}>
                <Activity className="size-4" aria-hidden="true" />
                Inspect Security Events
              </Link>
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export default AdminDashboardPage;
