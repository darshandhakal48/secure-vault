import {
  AlertTriangle,
  ArrowRight,
  Copy,
  ExternalLink,
  KeyRound,
  Plus,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';

import { useVaultSession, type VaultCategoryFilter, type VaultSortOrder } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { EmptyState, notify } from '@/components/feedback';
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
import { VaultAccessGate } from '@/features/vault/components/VaultAccessGate';
import { useDocumentTitle } from '@/hooks';
import { copyWithOptionalAutoClear } from '@/lib/clipboard';
import { CREDENTIAL_CATEGORIES, type CredentialCategory } from '@/lib/crypto';
import { formatTimestamp } from '@/lib/date';
import { formatCategoryLabel } from '@/lib/validation';
import { formatVaultOperationError } from '@/lib/vault';

function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/** Client-decrypted Vault Item listing, local search, category filtering, and sorting (`/app/vault`). */
export function VaultListPage() {
  useDocumentTitle('Vault');

  const {
    items,
    corruptedItems,
    searchQuery,
    categoryFilter,
    sortOrder,
    preferences,
    isBusy,
    setSearchQuery,
    setCategoryFilter,
    setSortOrder,
    deleteItem,
  } = useVaultSession();

  const [corruptedToDelete, setCorruptedToDelete] = useState<string | null>(null);

  const filteredItems = useMemo(() => {
    const normalizedQuery = searchQuery.trim().toLowerCase();

    const matched = items.filter((entry) => {
      if (categoryFilter !== 'all' && entry.credential.category !== categoryFilter) {
        return false;
      }
      if (!normalizedQuery) {
        return true;
      }
      const haystack = [
        entry.credential.serviceName,
        entry.credential.username,
        entry.credential.websiteUrl,
        formatCategoryLabel(entry.credential.category),
        ...(entry.credential.tags ?? []),
      ]
        .join(' ')
        .toLowerCase();

      return haystack.includes(normalizedQuery);
    });

    return [...matched].sort((a, b) => {
      switch (sortOrder) {
        case 'name_asc':
          return a.credential.serviceName.localeCompare(b.credential.serviceName);
        case 'category_asc':
          return (
            a.credential.category.localeCompare(b.credential.category) ||
            a.credential.serviceName.localeCompare(b.credential.serviceName)
          );
        default:
          return b.updatedAt.localeCompare(a.updatedAt);
      }
    });
  }, [items, searchQuery, categoryFilter, sortOrder]);

  const handleCopyUsername = async (username: string): Promise<void> => {
    if (!username) {
      notify.info('No username recorded for this Credential');
      return;
    }
    const result = await copyWithOptionalAutoClear(username, preferences.clipboardClearSeconds);
    if (result.copied) {
      notify.success('Username copied', {
        description: result.scheduledAutoClear
          ? `Clipboard auto-clear scheduled in ${preferences.clipboardClearSeconds}s.`
          : 'Clipboard contents remain accessible to other apps until overwritten.',
      });
    } else {
      notify.error('Clipboard access unavailable');
    }
  };

  const handleDeleteCorrupted = async (): Promise<void> => {
    if (!corruptedToDelete) {
      return;
    }
    try {
      await deleteItem(corruptedToDelete);
      notify.success('Corrupted Vault Item removed');
    } catch (err) {
      notify.error('Failed to remove Vault Item', {
        description: formatVaultOperationError(err),
      });
    } finally {
      setCorruptedToDelete(null);
    }
  };

  const hasFilters = searchQuery.trim().length > 0 || categoryFilter !== 'all';

  return (
    <VaultAccessGate>
      <div className="space-y-6">
        <div className="flex flex-col gap-3 rounded-xl border border-border bg-card p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-1 flex-wrap items-center gap-3">
            <div className="relative min-w-56 flex-1">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search local Credentials (title, username, website, tags)…"
                aria-label="Search decrypted Credentials locally"
                className="pl-9"
              />
            </div>

            <Select
              value={categoryFilter}
              onValueChange={(value) => setCategoryFilter(value as VaultCategoryFilter)}
            >
              <SelectTrigger className="w-40" aria-label="Filter by category">
                <SelectValue placeholder="All categories" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All categories</SelectItem>
                {CREDENTIAL_CATEGORIES.map((category: CredentialCategory) => (
                  <SelectItem key={category} value={category}>
                    {formatCategoryLabel(category)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Select
              value={sortOrder}
              onValueChange={(value) => setSortOrder(value as VaultSortOrder)}
            >
              <SelectTrigger className="w-44" aria-label="Sort credentials">
                <SelectValue placeholder="Sort by" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="updated_desc">Recently updated</SelectItem>
                <SelectItem value="name_asc">Service name (A–Z)</SelectItem>
                <SelectItem value="category_asc">Category</SelectItem>
              </SelectContent>
            </Select>

            {hasFilters ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSearchQuery('');
                  setCategoryFilter('all');
                }}
              >
                <X className="size-3.5" aria-hidden="true" />
                Clear
              </Button>
            ) : null}
          </div>

          <Button asChild size="sm">
            <Link to={APP_ROUTES.appVaultNew}>
              <Plus className="size-4" aria-hidden="true" />
              Add Password
            </Link>
          </Button>
        </div>

        {corruptedItems.length > 0 ? (
          <Card className="border-destructive/40 bg-destructive/10">
            <CardHeader className="pb-3">
              <div className="flex items-center gap-2 text-red-300">
                <AlertTriangle className="size-4" aria-hidden="true" />
                <CardTitle className="text-base">Quarantined Vault Items</CardTitle>
              </div>
              <CardDescription className="text-red-200/80">
                The following Vault Items failed AES-256-GCM authentication or schema validation and
                cannot be decrypted safely.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2 pt-0">
              {corruptedItems.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-card/70 px-3.5 py-2.5 text-xs"
                >
                  <div>
                    <p className="font-mono text-foreground">{item.id}</p>
                    <p className="text-muted-foreground">{item.reason}</p>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    disabled={isBusy}
                    onClick={() => setCorruptedToDelete(item.id)}
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    Delete Corrupted Item
                  </Button>
                </div>
              ))}
            </CardContent>
          </Card>
        ) : null}

        {items.length === 0 ? (
          <EmptyState
            icon={<KeyRound className="size-5 text-primary" aria-hidden="true" />}
            title="No Credentials in Vault"
            description="Create your first encrypted Credential. Every secret is encrypted in your browser prior to persistence."
            action={
              <Button asChild>
                <Link to={APP_ROUTES.appVaultNew}>
                  <Plus className="size-4" aria-hidden="true" />
                  Add First Credential
                </Link>
              </Button>
            }
          />
        ) : filteredItems.length === 0 ? (
          <EmptyState
            icon={<Search className="size-5 text-muted-foreground" aria-hidden="true" />}
            title="No matching Credentials"
            description="Adjust your local search query or category filter."
            action={
              <Button
                variant="outline"
                onClick={() => {
                  setSearchQuery('');
                  setCategoryFilter('all');
                }}
              >
                Clear search &amp; filters
              </Button>
            }
          />
        ) : (
          <div className="grid gap-3">
            {filteredItems.map((entry) => {
              const showWebsiteLink =
                entry.credential.websiteUrl && isSafeHttpUrl(entry.credential.websiteUrl);
              return (
                <Card key={entry.id} className="transition-colors hover:border-primary/40">
                  <CardContent className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Link
                          to={`/app/vault/${entry.id}`}
                          className="truncate text-base font-semibold text-foreground hover:text-primary focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:outline-none"
                        >
                          {entry.credential.serviceName}
                        </Link>
                        <Badge variant="neutral">
                          {formatCategoryLabel(entry.credential.category)}
                        </Badge>
                        {entry.credential.tags?.slice(0, 3).map((tag) => (
                          <Badge key={tag} variant="outline">
                            {tag}
                          </Badge>
                        ))}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                        <span className="truncate">
                          {entry.credential.username || 'No username'}
                        </span>
                        {entry.credential.websiteUrl ? (
                          showWebsiteLink ? (
                            <a
                              href={entry.credential.websiteUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-info hover:underline"
                            >
                              {entry.credential.websiteUrl}
                              <ExternalLink className="size-3" aria-hidden="true" />
                            </a>
                          ) : (
                            <span className="truncate">{entry.credential.websiteUrl}</span>
                          )
                        ) : null}
                        <span>Updated {formatTimestamp(entry.updatedAt)}</span>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      {entry.credential.username ? (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            void handleCopyUsername(entry.credential.username);
                          }}
                        >
                          <Copy className="size-3.5" aria-hidden="true" />
                          Copy Username
                        </Button>
                      ) : null}
                      <Button asChild size="sm" variant="secondary">
                        <Link to={`/app/vault/${entry.id}`}>
                          Open
                          <ArrowRight className="size-3.5" aria-hidden="true" />
                        </Link>
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )}

        <AlertDialog
          open={corruptedToDelete !== null}
          onOpenChange={(open) => {
            if (!open) setCorruptedToDelete(null);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete Corrupted Vault Item?</AlertDialogTitle>
              <AlertDialogDescription>
                This permanently removes the unrecoverable Vault Item{' '}
                <span className="font-mono text-foreground">{corruptedToDelete}</span> from the
                server. This action cannot be undone.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={() => {
                  void handleDeleteCorrupted();
                }}
              >
                Delete Permanently
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    </VaultAccessGate>
  );
}

export default VaultListPage;
