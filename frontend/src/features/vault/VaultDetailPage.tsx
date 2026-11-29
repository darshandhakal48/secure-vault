import { ArrowLeft, Copy, Edit3, ExternalLink, Eye, EyeOff, Shield, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';

import { useVaultSession, useVaultState } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { PasswordStrengthMeter } from '@/components/crypto';
import { ErrorState, notify, SectionLoadingState } from '@/components/feedback';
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
import { Separator } from '@/components/ui/separator';
import { CredentialForm } from '@/features/vault/components/CredentialForm';
import { VaultAccessGate } from '@/features/vault/components/VaultAccessGate';
import { useDocumentTitle } from '@/hooks';
import { copyWithOptionalAutoClear } from '@/lib/clipboard';
import type { CredentialPayloadV1 } from '@/lib/crypto';
import { formatTimestamp } from '@/lib/date';
import { canonicalUuidSchema, formatCategoryLabel } from '@/lib/validation';
import { formatVaultOperationError, type DecryptedVaultItem } from '@/lib/vault';

function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

interface UnlockedDetailContentProps {
  readonly itemId: string;
}

function UnlockedDetailContent({ itemId }: UnlockedDetailContentProps) {
  const navigate = useNavigate();
  const { items, preferences, isBusy, refreshSingleItem, updateItem, deleteItem } =
    useVaultSession();

  const uuidValid = canonicalUuidSchema.safeParse(itemId).success;
  const cachedItem = items.find((entry) => entry.id === itemId);

  const [fetchedItem, setFetchedItem] = useState<DecryptedVaultItem | null>(cachedItem ?? null);
  const [loading, setLoading] = useState(!cachedItem && uuidValid);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [passwordRevealed, setPasswordRevealed] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);

  useEffect(() => {
    if (!uuidValid) {
      return;
    }

    let cancelled = false;
    void refreshSingleItem(itemId)
      .then((verified) => {
        if (!cancelled) {
          setFetchedItem(verified);
          setLoadError(null);
          setLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setLoadError(formatVaultOperationError(err));
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [itemId, uuidValid, refreshSingleItem]);

  useEffect(() => {
    return () => {
      setPasswordRevealed(false);
    };
  }, [itemId]);

  if (!uuidValid) {
    return (
      <ErrorState
        kind="page"
        title="Invalid Vault Item ID"
        message="The requested Vault Item identifier is not a valid canonical UUID."
        action={
          <Button asChild size="sm" variant="outline">
            <Link to={APP_ROUTES.appVault}>Return to Vault</Link>
          </Button>
        }
      />
    );
  }

  if (loading && !fetchedItem) {
    return <SectionLoadingState label="Retrieving and verifying Vault Item…" />;
  }

  if (loadError) {
    return (
      <ErrorState
        kind="page"
        title="Unable to verify Credential"
        message={loadError}
        action={
          <Button asChild size="sm" variant="outline">
            <Link to={APP_ROUTES.appVault}>Return to Vault</Link>
          </Button>
        }
      />
    );
  }

  const activeItem = cachedItem ?? fetchedItem;
  if (!activeItem) {
    return (
      <ErrorState
        kind="page"
        title="Credential not found"
        message="This Vault Item could not be found."
        action={
          <Button asChild size="sm" variant="outline">
            <Link to={APP_ROUTES.appVault}>Return to Vault</Link>
          </Button>
        }
      />
    );
  }

  const handleCopy = async (value: string, label: string): Promise<void> => {
    const result = await copyWithOptionalAutoClear(value, preferences.clipboardClearSeconds);
    if (result.copied) {
      notify.success(`${label} copied`, {
        description: result.scheduledAutoClear
          ? `Best-effort clear scheduled after ${preferences.clipboardClearSeconds}s (if unchanged and permission granted).`
          : 'Note: clipboard contents may remain readable by other applications until overwritten.',
      });
    } else {
      notify.error('Clipboard access unavailable', {
        description:
          'Copy manually using your browser shortcut if clipboard permissions are blocked.',
      });
    }
  };

  const handleUpdate = async (credential: CredentialPayloadV1): Promise<void> => {
    setSaveError(null);
    try {
      const updated = await updateItem(activeItem.id, credential);
      setFetchedItem(updated);
      setEditing(false);
      setPasswordRevealed(false);
      notify.success('Credential updated', {
        description: 'Re-encrypted with a fresh 96-bit nonce and persisted.',
      });
    } catch (err) {
      setSaveError(formatVaultOperationError(err));
    }
  };

  const handleDelete = async (): Promise<void> => {
    try {
      await deleteItem(activeItem.id);
      notify.success('Credential deleted', {
        description: `${activeItem.credential.serviceName} has been removed from your Vault.`,
      });
      void navigate(APP_ROUTES.appVault, { replace: true });
    } catch (err) {
      notify.error('Delete failed', {
        description: formatVaultOperationError(err),
      });
    } finally {
      setDeleteOpen(false);
    }
  };

  if (editing) {
    return (
      <Card className="mx-auto max-w-2xl">
        <CardHeader>
          <CardTitle>Edit {activeItem.credential.serviceName}</CardTitle>
          <CardDescription>
            Preserves item UUID <span className="font-mono">{activeItem.id}</span> and rotates the
            AES-256-GCM nonce upon saving.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <CredentialForm
            mode="edit"
            initialCredential={activeItem.credential}
            submitLabel="Save & Re-Encrypt"
            isBusy={isBusy}
            submitError={saveError}
            onSubmit={handleUpdate}
            onCancel={() => {
              setEditing(false);
              setSaveError(null);
            }}
          />
        </CardContent>
      </Card>
    );
  }

  const { credential } = activeItem;
  const showWebsiteLink = credential.websiteUrl && isSafeHttpUrl(credential.websiteUrl);

  return (
    <div className="mx-auto max-w-2xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button asChild variant="ghost" size="sm">
          <Link to={APP_ROUTES.appVault}>
            <ArrowLeft className="size-4" aria-hidden="true" />
            Back to Vault
          </Link>
        </Button>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              setPasswordRevealed(false);
              setEditing(true);
            }}
          >
            <Edit3 className="size-3.5" aria-hidden="true" />
            Edit
          </Button>
          <Button
            type="button"
            variant="destructive"
            size="sm"
            disabled={isBusy}
            onClick={() => setDeleteOpen(true)}
          >
            <Trash2 className="size-3.5" aria-hidden="true" />
            Delete
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-xl">{credential.serviceName}</CardTitle>
            <Badge variant="neutral">{formatCategoryLabel(credential.category)}</Badge>
          </div>
          <CardDescription>
            Verified AES-256-GCM payload (schema v{activeItem.schemaVersion}) • Updated{' '}
            {formatTimestamp(activeItem.updatedAt)}
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1">
              <p className="text-xs font-medium text-muted-foreground">Username or Email</p>
              <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-surface px-3 py-2 text-sm">
                <span className="truncate font-mono text-foreground">
                  {credential.username || '—'}
                </span>
                {credential.username ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    aria-label="Copy username"
                    onClick={() => {
                      void handleCopy(credential.username, 'Username');
                    }}
                  >
                    <Copy className="size-3.5" aria-hidden="true" />
                  </Button>
                ) : null}
              </div>
            </div>

            <div className="space-y-1">
              <p className="text-xs font-medium text-muted-foreground">Website</p>
              <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-surface px-3 py-2 text-sm">
                {credential.websiteUrl ? (
                  showWebsiteLink ? (
                    <a
                      href={credential.websiteUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-w-0 items-center gap-1.5 truncate text-info hover:underline"
                    >
                      <span className="truncate">{credential.websiteUrl}</span>
                      <ExternalLink className="size-3.5 shrink-0" aria-hidden="true" />
                    </a>
                  ) : (
                    <span className="truncate text-foreground">{credential.websiteUrl}</span>
                  )
                ) : (
                  <span className="text-muted-foreground">—</span>
                )}
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-xs font-medium text-muted-foreground">Password</p>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-surface px-3 py-2.5">
              <span
                data-testid="credential-password-display"
                className="min-w-0 flex-1 truncate font-mono text-sm text-foreground"
              >
                {credential.password
                  ? passwordRevealed
                    ? credential.password
                    : '••••••••••••'
                  : '—'}
              </span>
              {credential.password ? (
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    aria-pressed={passwordRevealed}
                    aria-label={passwordRevealed ? 'Hide password' : 'Reveal password'}
                    onClick={() => setPasswordRevealed((prev) => !prev)}
                  >
                    {passwordRevealed ? (
                      <EyeOff className="size-3.5" aria-hidden="true" />
                    ) : (
                      <Eye className="size-3.5" aria-hidden="true" />
                    )}
                    <span>{passwordRevealed ? 'Hide' : 'Reveal'}</span>
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    aria-label="Copy password"
                    onClick={() => {
                      void handleCopy(credential.password, 'Password');
                    }}
                  >
                    <Copy className="size-3.5" aria-hidden="true" />
                    Copy
                  </Button>
                </div>
              ) : null}
            </div>

            {credential.password ? (
              <PasswordStrengthMeter
                password={credential.password}
                userInputs={[credential.serviceName, credential.username].filter(Boolean)}
              />
            ) : null}
          </div>

          {credential.tags && credential.tags.length > 0 ? (
            <div className="space-y-1.5">
              <p className="text-xs font-medium text-muted-foreground">Tags</p>
              <div className="flex flex-wrap gap-1.5">
                {credential.tags.map((tag) => (
                  <Badge key={tag} variant="outline">
                    {tag}
                  </Badge>
                ))}
              </div>
            </div>
          ) : null}

          {credential.notes ? (
            <div className="space-y-1.5">
              <p className="text-xs font-medium text-muted-foreground">Private Notes</p>
              <div className="rounded-lg border border-border bg-surface p-3 text-sm whitespace-pre-wrap text-foreground">
                {credential.notes}
              </div>
            </div>
          ) : null}

          <Separator />

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>Created {formatTimestamp(activeItem.createdAt)}</span>
            <span className="inline-flex items-center gap-1.5">
              <Shield className="size-3.5 text-primary" aria-hidden="true" />
              AAD Item ID: <span className="font-mono">{activeItem.id}</span>
            </span>
          </div>
        </CardContent>
      </Card>

      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {credential.serviceName}?</AlertDialogTitle>
            <AlertDialogDescription>
              This permanently removes the encrypted Credential for{' '}
              <span className="font-medium text-foreground">
                {credential.username || credential.serviceName}
              </span>{' '}
              from your Vault. This action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                void handleDelete();
              }}
            >
              Delete Credential
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

/** View, verify, edit, copy, and delete a single encrypted Credential (`/app/vault/:id`). */
export function VaultDetailPage() {
  useDocumentTitle('Credential Details');
  const { id = '' } = useParams<{ id: string }>();
  const { vaultState } = useVaultState();

  return (
    <VaultAccessGate>
      {vaultState === 'unlocked' ? <UnlockedDetailContent key={id} itemId={id} /> : null}
    </VaultAccessGate>
  );
}

export default VaultDetailPage;
