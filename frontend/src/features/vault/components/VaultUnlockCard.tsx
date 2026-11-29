import { zodResolver } from '@hookform/resolvers/zod';
import { Lock, Shield } from 'lucide-react';
import { useState } from 'react';
import { useForm } from 'react-hook-form';

import { useAuth, useVaultSession } from '@/app/providers';
import { notify } from '@/components/feedback';
import { FormErrorBanner, FormPasswordField } from '@/components/forms';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { checkCryptoCapabilities } from '@/lib/crypto';
import { unlockMasterPasswordSchema, type UnlockMasterPasswordValues } from '@/lib/validation';
import { formatVaultOperationError } from '@/lib/vault';

/**
 * Local Master Password unlock card:
 * fetches KDF + verification sentinel metadata (`GET /api/v1/vault`), derives the key
 * inside a Web Worker, authenticates the sentinel via AES-256-GCM, and decrypts items locally.
 */
export function VaultUnlockCard() {
  const { user } = useAuth();
  const { unlockVault, isBusy } = useVaultSession();
  const capabilities = checkCryptoCapabilities();

  const [submitError, setSubmitError] = useState<string | null>(null);

  const {
    control,
    handleSubmit,
    reset,
    formState: { isSubmitting },
  } = useForm<UnlockMasterPasswordValues>({
    resolver: zodResolver(unlockMasterPasswordSchema),
    defaultValues: {
      masterPassword: '',
    },
  });

  const working = isSubmitting || isBusy || !capabilities.supported;

  const onSubmit = async (values: UnlockMasterPasswordValues): Promise<void> => {
    setSubmitError(null);
    try {
      await unlockVault(values.masterPassword);
      reset({ masterPassword: '' });
      notify.success('Vault unlocked', {
        description: 'Credentials decrypted cleanly inside browser memory.',
      });
    } catch (err) {
      reset({ masterPassword: '' });
      setSubmitError(formatVaultOperationError(err));
    }
  };

  return (
    <Card className="mx-auto max-w-lg">
      <CardHeader>
        <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
          <div className="flex size-10 items-center justify-center rounded-lg border border-border bg-surface text-primary">
            <Lock className="size-5" aria-hidden="true" />
          </div>
          <Badge variant="neutral">Unlock Required</Badge>
        </div>
        <CardTitle className="text-xl">Unlock Your Vault</CardTitle>
        <CardDescription>
          Signed in as <span className="font-medium text-foreground">{user?.email}</span>. Enter
          your Master Password to derive your encryption key locally and verify your Vault sentinel.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4 pt-0">
        <div className="flex items-start gap-2.5 rounded-lg border border-border bg-surface p-3 text-xs leading-relaxed text-muted-foreground">
          <Shield className="mt-0.5 size-4 shrink-0 text-info" aria-hidden="true" />
          <p>
            Verification runs purely client-side via <span className="font-mono">Argon2id</span> +{' '}
            <span className="font-mono">AES-256-GCM</span>. Your Master Password is never
            transmitted to SecureVault servers.
          </p>
        </div>

        {!capabilities.supported ? (
          <FormErrorBanner
            message={`Required browser cryptography capabilities are missing: ${capabilities.missingCapabilities.join(', ')}`}
          />
        ) : null}

        <FormErrorBanner message={submitError} />

        <form
          onSubmit={(event) => {
            void handleSubmit(onSubmit)(event);
          }}
          noValidate
          className="space-y-4"
        >
          <FormPasswordField
            control={control}
            name="masterPassword"
            label="Master Password"
            autoComplete="off"
            placeholder="Enter your Master Password"
            disabled={working}
            required
          />

          <Button
            type="submit"
            className="w-full"
            loading={isSubmitting || isBusy}
            disabled={working}
          >
            {isSubmitting || isBusy ? 'Deriving Key & Decrypting Vault…' : 'Unlock Vault'}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
