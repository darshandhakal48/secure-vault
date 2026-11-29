import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Dices,
  Info,
  Plus,
  Repeat,
  Ruler,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';

import { useVaultSession, useVaultState } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { EmptyState } from '@/components/feedback';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { VaultAccessGate } from '@/features/vault/components/VaultAccessGate';
import { useDocumentTitle } from '@/hooks';
import { analyzeVaultSecurityHealth } from '@/lib/crypto';
import { formatTimestamp } from '@/lib/date';

/**
 * In-memory local Security Health overview (`/app/security`).
 * Evaluates Weak (`score < 3`), Short (`< 12`), Reused (`2+` matches), and Needs Review
 * exclusively over decrypted Credentials while unlocked (`SECURITY_ARCHITECTURE.md` §3).
 */
export function SecurityHealthPage() {
  useDocumentTitle('Security Health');
  const { vaultState } = useVaultState();
  const { items } = useVaultSession();
  const [showHealthyToo, setShowHealthyToo] = useState(false);

  const report = useMemo(() => {
    if (vaultState !== 'unlocked') {
      return null;
    }
    return analyzeVaultSecurityHealth(
      items.map((entry) => ({
        id: entry.id,
        serviceName: entry.credential.serviceName,
        username: entry.credential.username,
        password: entry.credential.password,
      })),
    );
  }, [vaultState, items]);

  const updatedAtById = useMemo(() => {
    return new Map(items.map((entry) => [entry.id, entry.updatedAt]));
  }, [items]);

  const serviceNameById = useMemo(() => {
    return new Map(items.map((entry) => [entry.id, entry.credential.serviceName]));
  }, [items]);

  const displayedFindings = useMemo(() => {
    if (!report) {
      return [];
    }
    return showHealthyToo ? report.items : report.items.filter((item) => item.needsReview);
  }, [report, showHealthyToo]);

  return (
    <VaultAccessGate>
      <div className="space-y-6">
        {!report || report.totalCount === 0 ? (
          <EmptyState
            icon={<ShieldCheck className="size-5 text-primary" aria-hidden="true" />}
            title="No Credentials to analyze yet"
            description="Add Credentials to your unlocked Vault to evaluate password strength, length, and reuse locally in browser memory."
            action={
              <>
                <Button asChild size="sm">
                  <Link to={APP_ROUTES.appVaultNew}>
                    <Plus className="size-4" aria-hidden="true" />
                    Add Credential
                  </Link>
                </Button>
                <Button asChild variant="outline" size="sm">
                  <Link to={APP_ROUTES.appGenerator}>
                    <Dices className="size-4" aria-hidden="true" />
                    Generate Password
                  </Link>
                </Button>
              </>
            }
          />
        ) : (
          <>
            <section
              aria-label="Security Health summary"
              className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5"
            >
              <Card>
                <CardHeader className="pb-2">
                  <CardDescription>Total Analyzed</CardDescription>
                  <CardTitle className="text-2xl">{report.totalCount}</CardTitle>
                </CardHeader>
                <CardContent className="text-xs text-muted-foreground">
                  Evaluated in browser memory
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardDescription>Weak (&lt; 3/4)</CardDescription>
                    <ShieldAlert className="size-4 text-destructive" aria-hidden="true" />
                  </div>
                  <CardTitle className="text-2xl">{report.weakCount}</CardTitle>
                </CardHeader>
                <CardContent className="text-xs text-muted-foreground">
                  Offline <span className="font-mono">@zxcvbn-ts</span> score &lt; 3
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardDescription>Short (&lt; 12 chars)</CardDescription>
                    <Ruler className="size-4 text-warning" aria-hidden="true" />
                  </div>
                  <CardTitle className="text-2xl">{report.shortCount}</CardTitle>
                </CardHeader>
                <CardContent className="text-xs text-muted-foreground">
                  Under recommended 12-char floor
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardDescription>Reused</CardDescription>
                    <Repeat className="size-4 text-warning" aria-hidden="true" />
                  </div>
                  <CardTitle className="text-2xl">{report.reusedCount}</CardTitle>
                </CardHeader>
                <CardContent className="text-xs text-muted-foreground">
                  Shared across 2+ Credentials
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardDescription>Needs Review</CardDescription>
                    {report.needsReviewCount > 0 ? (
                      <AlertTriangle className="size-4 text-warning" aria-hidden="true" />
                    ) : (
                      <CheckCircle2 className="size-4 text-success" aria-hidden="true" />
                    )}
                  </div>
                  <CardTitle className="text-2xl">{report.needsReviewCount}</CardTitle>
                </CardHeader>
                <CardContent className="text-xs text-muted-foreground">
                  Union of Weak, Short &amp; Reused
                </CardContent>
              </Card>
            </section>

            <div className="flex items-start gap-2.5 rounded-xl border border-border bg-surface/70 p-4 text-xs leading-relaxed text-muted-foreground">
              <Info className="mt-0.5 size-4 shrink-0 text-info" aria-hidden="true" />
              <div>
                <p className="font-semibold text-foreground">
                  External Breach Monitoring (v1): Unsupported
                </p>
                <p className="mt-0.5">
                  All Security Health analysis executes offline in browser memory over unlocked
                  Credentials. Plaintext passwords and hashes are never sent to SecureVault servers
                  or third-party breach APIs, and analysis state clears immediately when locked.
                </p>
              </div>
            </div>

            {report.reusedGroups.length > 0 ? (
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">Reused Password Groups</CardTitle>
                  <CardDescription>
                    Credentials sharing identical passwords (compared ephemerally in memory without
                    displaying secret values).
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3 pt-0">
                  {report.reusedGroups.map((group, idx) => (
                    <div
                      key={idx}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warning/35 bg-warning/10 px-4 py-3 text-xs"
                    >
                      <div className="space-y-1">
                        <p className="font-semibold text-amber-200">
                          {group.count} Credentials reuse the same password
                        </p>
                        <div className="flex flex-wrap gap-2">
                          {group.itemIds.map((itemId) => (
                            <Link
                              key={itemId}
                              to={`/app/vault/${itemId}`}
                              className="rounded border border-border bg-card px-2 py-0.5 font-medium text-foreground hover:border-primary/50"
                            >
                              {serviceNameById.get(itemId) ?? itemId}
                            </Link>
                          ))}
                        </div>
                      </div>
                      <Button asChild size="sm" variant="outline">
                        <Link to={APP_ROUTES.appGenerator}>Generate Unique Replacement</Link>
                      </Button>
                    </div>
                  ))}
                </CardContent>
              </Card>
            ) : null}

            <Card>
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <CardTitle className="text-base">
                    {showHealthyToo ? 'All Analyzed Credentials' : 'Actionable Security Findings'}
                  </CardTitle>
                  <CardDescription>
                    Replace weak, short, or reused passwords via Credential detail editing and
                    remember to lock your Vault when stepping away.
                  </CardDescription>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setShowHealthyToo((prev) => !prev)}
                >
                  {showHealthyToo ? 'Show Findings Only' : `Show All (${report.totalCount})`}
                </Button>
              </CardHeader>

              <CardContent className="pt-0">
                {displayedFindings.length === 0 ? (
                  <div className="flex items-center gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
                    <CheckCircle2 className="size-5 shrink-0" aria-hidden="true" />
                    <div>
                      <p className="font-semibold">
                        All analyzed Credentials meet baseline criteria
                      </p>
                      <p className="text-xs text-emerald-200/80">
                        No Weak (&lt; 3/4), Short (&lt; 12 chars), or Reused passwords were detected
                        locally.
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="divide-y divide-border/60">
                    {displayedFindings.map((finding) => {
                      const updatedAt = updatedAtById.get(finding.id);
                      return (
                        <div
                          key={finding.id}
                          className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                        >
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="truncate text-sm font-semibold text-foreground">
                                {finding.serviceName}
                              </span>
                              {finding.isWeak ? (
                                <Badge variant="destructive">Weak ({finding.score}/4)</Badge>
                              ) : null}
                              {finding.isShort ? <Badge variant="warning">Short</Badge> : null}
                              {finding.isReused ? <Badge variant="warning">Reused</Badge> : null}
                              {!finding.needsReview ? (
                                <Badge variant="success">Strong ({finding.score}/4)</Badge>
                              ) : null}
                            </div>
                            <p className="truncate text-xs text-muted-foreground">
                              {finding.username || 'No username'}
                              {updatedAt ? ` • Last updated ${formatTimestamp(updatedAt)}` : ''}
                            </p>
                          </div>

                          <Button asChild size="sm" variant="secondary">
                            <Link to={`/app/vault/${finding.id}`}>
                              Review &amp; Update
                              <ArrowRight className="size-3.5" aria-hidden="true" />
                            </Link>
                          </Button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </VaultAccessGate>
  );
}

export default SecurityHealthPage;
