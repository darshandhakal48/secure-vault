import { zodResolver } from '@hookform/resolvers/zod';
import { AlertTriangle, KeyRound, Lock, LogOut, ShieldCheck, Sliders } from 'lucide-react';
import { useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';
import { Link, useNavigate } from 'react-router-dom';

import { useAuth, useVaultSession, useVaultState } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { PasswordStrengthMeter } from '@/components/crypto';
import { notify } from '@/components/feedback';
import { FormErrorBanner, FormPasswordField } from '@/components/forms';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useDocumentTitle } from '@/hooks';
import { authApi, normalizeApiError } from '@/lib/api';
import {
  AUTO_LOCK_OPTIONS,
  CLIPBOARD_CLEAR_OPTIONS,
  type AutoLockMinutes,
  type ClipboardClearSeconds,
} from '@/lib/preferences';
import {
  changeAccountPasswordFormSchema,
  changeMasterPasswordFormSchema,
  type ChangeAccountPasswordFormValues,
  type ChangeMasterPasswordFormValues,
} from '@/lib/validation';
import { formatVaultOperationError } from '@/lib/vault';

/** Settings (`/app/settings`): Preferences, Account Password change, and atomic Master Password rotation. */
export function SettingsPage() {
  useDocumentTitle('Settings');
  const navigate = useNavigate();
  const { user, logout, clearSessionLocally } = useAuth();
  const { vaultState } = useVaultState();
  const {
    vaultMetadata,
    preferences,
    updatePreferences,
    lockVault,
    reencryptMasterPassword,
    isBusy,
  } = useVaultSession();

  const [accountPwdError, setAccountPwdError] = useState<{
    readonly message: string;
    readonly requestId?: string | undefined;
  } | null>(null);
  const [masterPwdError, setMasterPwdError] = useState<string | null>(null);

  const accountPwdForm = useForm<ChangeAccountPasswordFormValues>({
    resolver: zodResolver(changeAccountPasswordFormSchema),
    defaultValues: {
      currentPassword: '',
      newPassword: '',
      confirmNewPassword: '',
    },
  });

  const masterPwdForm = useForm<ChangeMasterPasswordFormValues>({
    resolver: zodResolver(changeMasterPasswordFormSchema),
    defaultValues: {
      currentMasterPassword: '',
      newMasterPassword: '',
      confirmNewMasterPassword: '',
    },
  });

  const watchedNewAccountPassword = useWatch({
    control: accountPwdForm.control,
    name: 'newPassword',
  });
  const watchedNewMasterPassword = useWatch({
    control: masterPwdForm.control,
    name: 'newMasterPassword',
  });

  const handleChangeAccountPassword = async (
    values: ChangeAccountPasswordFormValues,
  ): Promise<void> => {
    setAccountPwdError(null);
    try {
      await authApi.changePassword({
        current_password: values.currentPassword,
        new_password: values.newPassword,
      });

      accountPwdForm.reset({
        currentPassword: '',
        newPassword: '',
        confirmNewPassword: '',
      });

      lockVault();
      clearSessionLocally('password_changed');

      notify.success('Account Password updated', {
        description: 'All active Sessions were revoked. Please sign in again.',
      });
      void navigate(APP_ROUTES.login, { replace: true });
    } catch (err) {
      const normalized = normalizeApiError(err);
      setAccountPwdError({
        message: normalized.isUnauthorized
          ? 'Current Account Password is incorrect.'
          : normalized.message,
        requestId: normalized.requestId,
      });
    }
  };

  const handleChangeMasterPassword = async (
    values: ChangeMasterPasswordFormValues,
  ): Promise<void> => {
    setMasterPwdError(null);
    try {
      const updated = await reencryptMasterPassword(
        values.currentMasterPassword,
        values.newMasterPassword,
      );

      masterPwdForm.reset({
        currentMasterPassword: '',
        newMasterPassword: '',
        confirmNewMasterPassword: '',
      });

      notify.success('Master Password rotated', {
        description: `All Vault Items re-encrypted atomically (key version v${updated.key_version}).`,
      });
    } catch (err) {
      masterPwdForm.reset({
        currentMasterPassword: '',
        newMasterPassword: '',
        confirmNewMasterPassword: '',
      });
      setMasterPwdError(formatVaultOperationError(err));
    }
  };

  const handleSignOut = async (): Promise<void> => {
    lockVault();
    await logout();
    notify.info('Signed out', {
      description: 'Session revoked and browser state cleared.',
    });
    void navigate(APP_ROUTES.login, { replace: true });
  };

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Sliders className="size-4 text-primary" aria-hidden="true" />
              <CardTitle className="text-base">Workspace Preferences</CardTitle>
            </div>
            <CardDescription>
              Stored locally per Account ID as non-secret browser preferences only.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="space-y-2">
              <Label htmlFor="auto-lock-select">Inactivity Auto-Lock Timeout</Label>
              <Select
                value={String(preferences.autoLockMinutes)}
                onValueChange={(value) => {
                  const next = Number(value) as AutoLockMinutes;
                  updatePreferences({ ...preferences, autoLockMinutes: next });
                  notify.success('Auto-lock preference saved', {
                    description: `Unlocked Vault will lock after ${next} minute(s) of inactivity.`,
                  });
                }}
              >
                <SelectTrigger id="auto-lock-select" aria-label="Inactivity auto-lock timeout">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {AUTO_LOCK_OPTIONS.map((mins) => (
                    <SelectItem key={mins} value={String(mins)}>
                      {mins} {mins === 1 ? 'minute' : 'minutes'}
                      {mins === 5 ? ' (Default)' : ''}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                Automatically releases the in-memory key handle and clears decrypted Credentials.
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="clipboard-clear-select">Best-Effort Clipboard Auto-Clear</Label>
              <Select
                value={String(preferences.clipboardClearSeconds)}
                onValueChange={(value) => {
                  const next = Number(value) as ClipboardClearSeconds;
                  updatePreferences({ ...preferences, clipboardClearSeconds: next });
                  notify.success('Clipboard preference saved');
                }}
              >
                <SelectTrigger id="clipboard-clear-select" aria-label="Clipboard auto-clear timer">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CLIPBOARD_CLEAR_OPTIONS.map((secs) => (
                    <SelectItem key={secs} value={String(secs)}>
                      {secs === 0 ? 'Off (manual clear only)' : `${secs} seconds (when permitted)`}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs leading-relaxed text-muted-foreground">
                Clipboard contents remain readable by other OS apps after copying. Best-effort
                clearing runs only if browser <span className="font-mono">clipboard-read</span>{' '}
                permission is granted and current clipboard text still matches the copied secret.
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
                <CardTitle className="text-base">Account &amp; Vault Controls</CardTitle>
              </div>
              <Badge
                variant={
                  vaultState === 'unlocked'
                    ? 'success'
                    : vaultState === 'uninitialized'
                      ? 'warning'
                      : 'neutral'
                }
              >
                {vaultState}
              </Badge>
            </div>
            <CardDescription>
              Signed in as <span className="font-medium text-foreground">{user?.email}</span>
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-4">
            <div className="space-y-2 rounded-lg border border-border bg-surface p-3.5 text-xs text-muted-foreground">
              <p>
                <span className="font-semibold text-foreground">Key Derivation:</span>{' '}
                <span className="font-mono">{vaultMetadata?.kdf_algorithm ?? 'argon2id'}</span>
                {vaultMetadata
                  ? ` (${vaultMetadata.kdf_params.memory_kib} KiB, t=${vaultMetadata.kdf_params.iterations}, p=${vaultMetadata.kdf_params.parallelism})`
                  : ''}
              </p>
              <p>
                <span className="font-semibold text-foreground">Cipher &amp; Key Version:</span>{' '}
                <span className="font-mono">
                  {vaultMetadata?.encryption_algorithm ?? 'AES-256-GCM'}
                </span>{' '}
                {vaultMetadata ? `(v${vaultMetadata.key_version})` : ''}
              </p>
              <p>
                <span className="font-semibold text-foreground">Recovery Policy (v1):</span> Neither
                Account Passwords nor Master Passwords can be recovered if forgotten.
              </p>
            </div>

            <div className="flex flex-wrap gap-2.5">
              {vaultState === 'unlocked' ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    lockVault('manual');
                    notify.info('Vault locked', {
                      description: 'Derived key and decrypted credentials cleared from memory.',
                    });
                  }}
                >
                  <Lock className="size-3.5" aria-hidden="true" />
                  Lock Vault Now
                </Button>
              ) : null}

              <Button asChild variant="secondary" size="sm">
                <Link to={APP_ROUTES.appProfile}>Manage Sessions</Link>
              </Button>

              <Button
                type="button"
                variant="destructive"
                size="sm"
                onClick={() => {
                  void handleSignOut();
                }}
              >
                <LogOut className="size-3.5" aria-hidden="true" />
                Sign out
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Change Account Password</CardTitle>
            <CardDescription>
              Updates your server Account Password (`POST /api/v1/auth/change-password`) and revokes
              all active Sessions cleanly. Never touches your Vault Master Password.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <FormErrorBanner
              message={accountPwdError?.message}
              requestId={accountPwdError?.requestId}
            />

            <form
              onSubmit={(event) => {
                void accountPwdForm.handleSubmit(handleChangeAccountPassword)(event);
              }}
              noValidate
              className="space-y-4"
            >
              <FormPasswordField
                control={accountPwdForm.control}
                name="currentPassword"
                label="Current Account Password"
                autoComplete="current-password"
                disabled={accountPwdForm.formState.isSubmitting}
                required
              />

              <FormPasswordField
                control={accountPwdForm.control}
                name="newPassword"
                label="New Account Password"
                autoComplete="new-password"
                description="Minimum 12 characters."
                disabled={accountPwdForm.formState.isSubmitting}
                required
              />

              {watchedNewAccountPassword ? (
                <PasswordStrengthMeter
                  password={watchedNewAccountPassword}
                  userInputs={user?.email ? [user.email] : []}
                />
              ) : null}

              <FormPasswordField
                control={accountPwdForm.control}
                name="confirmNewPassword"
                label="Confirm New Account Password"
                autoComplete="new-password"
                disabled={accountPwdForm.formState.isSubmitting}
                required
              />

              <Button type="submit" loading={accountPwdForm.formState.isSubmitting}>
                Update Account Password
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              <CardTitle className="text-base">Rotate Master Password</CardTitle>
            </div>
            <CardDescription>
              Verifies your current Master Password locally, generates a fresh salt, re-encrypts
              every Vault Item in your browser, and commits atomically via{' '}
              <span className="font-mono">PUT /api/v1/vault/re-encrypt</span>.
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-4">
            {!user?.has_vault ? (
              <div className="flex items-start gap-2.5 rounded-lg border border-border bg-surface p-3.5 text-xs text-muted-foreground">
                <AlertTriangle
                  className="mt-0.5 size-4 shrink-0 text-amber-300"
                  aria-hidden="true"
                />
                <div className="space-y-2">
                  <p>Initialize your Vault first before rotating a Master Password.</p>
                  <Button asChild size="sm" variant="outline">
                    <Link to={APP_ROUTES.appOverview}>Go to Vault Setup</Link>
                  </Button>
                </div>
              </div>
            ) : (
              <>
                <FormErrorBanner message={masterPwdError} />

                <form
                  onSubmit={(event) => {
                    void masterPwdForm.handleSubmit(handleChangeMasterPassword)(event);
                  }}
                  noValidate
                  className="space-y-4"
                >
                  <FormPasswordField
                    control={masterPwdForm.control}
                    name="currentMasterPassword"
                    label="Current Master Password"
                    autoComplete="off"
                    disabled={masterPwdForm.formState.isSubmitting || isBusy}
                    required
                  />

                  <FormPasswordField
                    control={masterPwdForm.control}
                    name="newMasterPassword"
                    label="New Master Password"
                    autoComplete="off"
                    description="Minimum 12 characters. Derived inside Web Worker; never sent to server."
                    disabled={masterPwdForm.formState.isSubmitting || isBusy}
                    required
                  />

                  <PasswordStrengthMeter
                    password={watchedNewMasterPassword ?? ''}
                    userInputs={user?.email ? [user.email] : []}
                  />

                  <FormPasswordField
                    control={masterPwdForm.control}
                    name="confirmNewMasterPassword"
                    label="Confirm New Master Password"
                    autoComplete="off"
                    disabled={masterPwdForm.formState.isSubmitting || isBusy}
                    required
                  />

                  <Button type="submit" loading={masterPwdForm.formState.isSubmitting || isBusy}>
                    Re-Encrypt Vault &amp; Rotate Key
                  </Button>
                </form>
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export default SettingsPage;
