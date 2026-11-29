import { zodResolver } from '@hookform/resolvers/zod';
import { AlertTriangle, KeyRound, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';

import { useAuth, useVaultSession } from '@/app/providers';
import { PasswordStrengthMeter } from '@/components/crypto';
import { notify } from '@/components/feedback';
import { FormCheckboxField, FormErrorBanner, FormPasswordField } from '@/components/forms';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { checkCryptoCapabilities } from '@/lib/crypto';
import { vaultInitFormSchema, type VaultInitFormValues } from '@/lib/validation';
import { formatVaultOperationError } from '@/lib/vault';

/**
 * First-time Vault Initialization flow (`POST /api/v1/vault`).
 * Generates salt + Argon2id key in Web Worker and encrypts verification sentinel locally;
 * Master Password and derived CryptoKey never leave the browser.
 */
export function VaultInitCard() {
  const { user } = useAuth();
  const { initializeVault, isBusy } = useVaultSession();
  const capabilities = checkCryptoCapabilities();

  const [submitError, setSubmitError] = useState<string | null>(null);

  const {
    control,
    handleSubmit,
    reset,
    formState: { isSubmitting },
  } = useForm<VaultInitFormValues>({
    resolver: zodResolver(vaultInitFormSchema),
    defaultValues: {
      masterPassword: '',
      confirmMasterPassword: '',
      acknowledgeNoRecovery: false,
    },
  });

  const watchedMasterPassword = useWatch({ control, name: 'masterPassword' });
  const working = isSubmitting || isBusy || !capabilities.supported;

  const onSubmit = async (values: VaultInitFormValues): Promise<void> => {
    setSubmitError(null);
    try {
      await initializeVault(values.masterPassword);
      reset({
        masterPassword: '',
        confirmMasterPassword: '',
        acknowledgeNoRecovery: false,
      });
      notify.success('Vault initialized and unlocked', {
        description: 'Your personal AES-256-GCM encryption key is ready in browser memory.',
      });
    } catch (err) {
      setSubmitError(formatVaultOperationError(err));
    }
  };

  return (
    <Card className="mx-auto max-w-2xl">
      <CardHeader>
        <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
          <div className="flex size-10 items-center justify-center rounded-lg border border-primary/30 bg-primary/15 text-primary">
            <KeyRound className="size-5" aria-hidden="true" />
          </div>
          <Badge variant="warning">Setup Required</Badge>
        </div>
        <CardTitle className="text-xl">Initialize Your Zero-Knowledge Vault</CardTitle>
        <CardDescription>
          Create your browser-only Master Password to derive your AES-256-GCM Vault key via Argon2id
          (64 MiB Web Worker).
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-5 pt-0">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="rounded-lg border border-border bg-surface p-3.5 text-xs leading-relaxed text-muted-foreground">
            <p className="flex items-center gap-1.5 font-semibold text-foreground">
              <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
              Separate From Account Password
            </p>
            <p className="mt-1">
              Your Master Password never travels over HTTP and is never sent to or stored on the
              server. Use a unique secret distinct from your Account Password.
            </p>
          </div>

          <div className="rounded-lg border border-warning/35 bg-warning/10 p-3.5 text-xs leading-relaxed text-muted-foreground">
            <p className="flex items-center gap-1.5 font-semibold text-amber-300">
              <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
              Permanent Loss If Forgotten
            </p>
            <p className="mt-1">
              SecureVault v1 cannot reset or decrypt a Vault if the Master Password is lost. Back up
              your Master Password securely before continuing.
            </p>
          </div>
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
            autoComplete="new-password"
            description="Minimum 12 characters. Derived strictly inside an isolated browser Web Worker."
            placeholder="Create a strong, memorable passphrase"
            disabled={working}
            required
          />

          <PasswordStrengthMeter
            password={watchedMasterPassword ?? ''}
            userInputs={user?.email ? [user.email] : []}
          />

          <FormPasswordField
            control={control}
            name="confirmMasterPassword"
            label="Confirm Master Password"
            autoComplete="new-password"
            placeholder="Re-enter your Master Password"
            disabled={working}
            required
          />

          <FormCheckboxField
            control={control}
            name="acknowledgeNoRecovery"
            label="I understand that forgetting my Master Password permanently prevents Vault decryption."
            disabled={working}
          />

          <Button
            type="submit"
            className="w-full"
            loading={isSubmitting || isBusy}
            disabled={working}
          >
            {isSubmitting || isBusy
              ? 'Deriving Key & Initializing Vault…'
              : 'Initialize & Unlock Vault'}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
