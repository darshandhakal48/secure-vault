import {
  AlertTriangle,
  ArrowRight,
  Dices,
  FolderKey,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useMemo } from 'react';
import { Link } from 'react-router-dom';

import { useVaultSession, useVaultState } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { EmptyState, notify } from '@/components/feedback';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { VaultInitCard } from '@/features/vault/components/VaultInitCard';
import { VaultUnlockCard } from '@/features/vault/components/VaultUnlockCard';
import { useDocumentTitle } from '@/hooks';
import { analyzeVaultSecurityHealth } from '@/lib/crypto';
import { formatTimestamp } from '@/lib/date';
import { formatCategoryLabel } from '@/lib/validation';

/** Personal Workspace Dashboard (`/app`): surfaces Vault Init/Unlock gates or live unlocked overview metrics. */
export function DashboardPage() {
  useDocumentTitle('Overview');
  const { vaultState } = useVaultState();
  const { vaultMetadata, items, corruptedItems, preferences, lockVault } = useVaultSession();

  const recentItems = useMemo(() => {
    return [...items].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, 5);
  }, [items]);

  const distinctCategories = useMemo(() => {
    return new Set(items.map((item) => item.credential.category)).size;
  }, [items]);

  const securityReport = useMemo(() => {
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

  if (vaultState === 'uninitialized') {
    return (
      <div className="space-y-6">
        <VaultInitCard />
      </div>
    );
  }

  if (vaultState === 'locked') {
    return (
      <div className="space-y-6">
        <VaultUnlockCard />
      </div>
    );
  }

  const needsReviewCount = securityReport?.needsReviewCount ?? 0;

  return (
    <div className="space-y-6">
      {corruptedItems.length > 0 ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-destructive/40 bg-destructive/10 p-4 text-sm text-red-200"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-red-300" aria-hidden="true" />
            <div>
              <p className="font-semibold">
                {corruptedItems.length} Vault Item(s) failed AES-256-GCM integrity verification
              </p>
              <p className="text-xs text-red-200/80">
                Corrupted payloads are quarantined and never partially displayed. Inspect affected
                item IDs inside the Vault view.
              </p>
            </div>
          </div>
          <Button asChild size="sm" variant="outline">
            <Link to={APP_ROUTES.appVault}>Review Vault</Link>
          </Button>
        </div>
      ) : null}

      <section
        aria-label="Vault overview metrics"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardDescription>Saved Credentials</CardDescription>
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
            </div>
            <CardTitle className="text-2xl">{items.length}</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground">
              Decrypted strictly inside active browser memory.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardDescription>Active Categories</CardDescription>
              <FolderKey className="size-4 text-info" aria-hidden="true" />
            </div>
            <CardTitle className="text-2xl">{distinctCategories}</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground">Out of 5 encrypted schema categories.</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardDescription>Needs Security Review</CardDescription>
              {needsReviewCount > 0 ? (
                <ShieldAlert className="size-4 text-warning" aria-hidden="true" />
              ) : (
                <ShieldCheck className="size-4 text-success" aria-hidden="true" />
              )}
            </div>
            <CardTitle className="text-2xl">{needsReviewCount}</CardTitle>
          </CardHeader>
          <CardContent>
            <Link
              to={APP_ROUTES.appSecurity}
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              Inspect Security Health
              <ArrowRight className="size-3" aria-hidden="true" />
            </Link>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardDescription>Vault Key Metadata</CardDescription>
              <Badge variant="success">v{vaultMetadata?.key_version ?? 1}</Badge>
            </div>
            <CardTitle className="text-lg font-semibold">
              {vaultMetadata?.encryption_algorithm ?? 'AES-256-GCM'}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground">
              KDF: <span className="font-mono">{vaultMetadata?.kdf_algorithm ?? 'argon2id'}</span> •
              Auto-lock {preferences.autoLockMinutes}m
            </p>
          </CardContent>
        </Card>
      </section>

      <section aria-label="Quick actions">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">Quick Actions</CardTitle>
            <CardDescription>
              Perform common Vault and cryptography workflows without leaving your workspace.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2.5">
            <Button asChild size="sm">
              <Link to={APP_ROUTES.appVaultNew}>
                <Plus className="size-4" aria-hidden="true" />
                Add Password
              </Link>
            </Button>
            <Button asChild variant="secondary" size="sm">
              <Link to={APP_ROUTES.appVault}>
                <KeyRound className="size-4" aria-hidden="true" />
                Open Vault
              </Link>
            </Button>
            <Button asChild variant="outline" size="sm">
              <Link to={APP_ROUTES.appGenerator}>
                <Dices className="size-4" aria-hidden="true" />
                Generate Password
              </Link>
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                lockVault('manual');
                notify.info('Vault locked', {
                  description: 'Encryption key and decrypted credentials cleared from memory.',
                });
              }}
            >
              <Lock className="size-4" aria-hidden="true" />
              Lock Vault
            </Button>
          </CardContent>
        </Card>
      </section>

      <section aria-labelledby="recent-items-heading">
        {items.length === 0 ? (
          <EmptyState
            icon={<KeyRound className="size-5 text-primary" aria-hidden="true" />}
            title="Your Vault is empty"
            description="Add your first encrypted Credential or generate a strong random password locally in your browser."
            action={
              <>
                <Button asChild size="sm">
                  <Link to={APP_ROUTES.appVaultNew}>
                    <Plus className="size-4" aria-hidden="true" />
                    Add Password
                  </Link>
                </Button>
                <Button asChild variant="outline" size="sm">
                  <Link to={APP_ROUTES.appGenerator}>
                    <Dices className="size-4" aria-hidden="true" />
                    Open Password Generator
                  </Link>
                </Button>
              </>
            }
          />
        ) : (
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div>
                <CardTitle id="recent-items-heading" className="text-base">
                  Recently Updated Credentials
                </CardTitle>
                <CardDescription>
                  Latest Vault Items decrypted in memory (ordered by server updated timestamp).
                </CardDescription>
              </div>
              <Button asChild variant="ghost" size="sm">
                <Link to={APP_ROUTES.appVault}>
                  View all
                  <ArrowRight className="size-3.5" aria-hidden="true" />
                </Link>
              </Button>
            </CardHeader>
            <CardContent className="divide-y divide-border/60 p-0">
              {recentItems.map((entry) => (
                <Link
                  key={entry.id}
                  to={`/app/vault/${entry.id}`}
                  className="flex flex-wrap items-center justify-between gap-3 px-6 py-3.5 transition-colors hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:outline-none"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-medium text-foreground">
                        {entry.credential.serviceName}
                      </span>
                      <Badge variant="neutral">
                        {formatCategoryLabel(entry.credential.category)}
                      </Badge>
                    </div>
                    <p className="truncate text-xs text-muted-foreground">
                      {entry.credential.username || 'No username recorded'}
                      {entry.credential.websiteUrl ? ` • ${entry.credential.websiteUrl}` : ''}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <span>{formatTimestamp(entry.updatedAt)}</span>
                    <ArrowRight className="size-3.5" aria-hidden="true" />
                  </div>
                </Link>
              ))}
            </CardContent>
          </Card>
        )}
      </section>
    </div>
  );
}

export default DashboardPage;
