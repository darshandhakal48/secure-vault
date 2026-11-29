import { zodResolver } from '@hookform/resolvers/zod';
import { Dices, Lock, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';

import { PasswordStrengthMeter } from '@/components/crypto';
import {
  FormErrorBanner,
  FormPasswordField,
  FormSelectField,
  FormTextField,
  FormTextareaField,
} from '@/components/forms';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import {
  CREDENTIAL_CATEGORIES,
  DEFAULT_GENERATED_PASSWORD_LENGTH,
  generatePassword,
  MAX_GENERATED_PASSWORD_LENGTH,
  MIN_GENERATED_PASSWORD_LENGTH,
  type CredentialPayloadV1,
} from '@/lib/crypto';
import {
  credentialFormSchema,
  formatCategoryLabel,
  parseTagsInput,
  type CredentialFormValues,
} from '@/lib/validation';

export interface CredentialFormProps {
  readonly mode: 'create' | 'edit';
  readonly initialCredential?: Partial<CredentialPayloadV1> | undefined;
  readonly submitLabel: string;
  readonly isBusy: boolean;
  readonly submitError?: string | null | undefined;
  readonly onSubmit: (credential: CredentialPayloadV1) => Promise<void>;
  readonly onCancel: () => void;
}

const CATEGORY_OPTIONS = CREDENTIAL_CATEGORIES.map((category) => ({
  value: category,
  label: formatCategoryLabel(category),
}));

/** Shared encrypted-payload Credential form supporting client-side password generation and Zod validation. */
export function CredentialForm({
  mode,
  initialCredential,
  submitLabel,
  isBusy,
  submitError,
  onSubmit,
  onCancel,
}: CredentialFormProps) {
  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [genLength, setGenLength] = useState(DEFAULT_GENERATED_PASSWORD_LENGTH);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genNumbers, setGenNumbers] = useState(true);
  const [genSymbols, setGenSymbols] = useState(true);
  const [genError, setGenError] = useState<string | null>(null);

  const {
    control,
    handleSubmit,
    setValue,
    reset,
    formState: { isSubmitting },
  } = useForm<CredentialFormValues>({
    resolver: zodResolver(credentialFormSchema),
    defaultValues: {
      serviceName: initialCredential?.serviceName ?? '',
      websiteUrl: initialCredential?.websiteUrl ?? '',
      username: initialCredential?.username ?? '',
      password: initialCredential?.password ?? '',
      category: initialCredential?.category ?? 'other',
      tagsInput: initialCredential?.tags ? initialCredential.tags.join(', ') : '',
      notes: initialCredential?.notes ?? '',
    },
  });

  const watchedPassword = useWatch({ control, name: 'password' });
  const watchedService = useWatch({ control, name: 'serviceName' });
  const watchedUsername = useWatch({ control, name: 'username' });

  const working = isSubmitting || isBusy;

  const handleGenerateInline = (): void => {
    setGenError(null);
    try {
      const result = generatePassword({
        length: genLength,
        uppercase: genUpper,
        lowercase: genLower,
        numbers: genNumbers,
        symbols: genSymbols,
      });
      setValue('password', result.password, { shouldValidate: true, shouldDirty: true });
    } catch (err) {
      setGenError(err instanceof Error ? err.message : 'Unable to generate password.');
    }
  };

  const handleValidSubmit = async (values: CredentialFormValues): Promise<void> => {
    const tags = parseTagsInput(values.tagsInput);
    const trimmedNotes = values.notes.trim();

    const payload: CredentialPayloadV1 = {
      serviceName: values.serviceName.trim(),
      websiteUrl: values.websiteUrl.trim(),
      username: values.username,
      password: values.password,
      category: values.category,
      ...(trimmedNotes.length > 0 ? { notes: values.notes } : {}),
      ...(tags.length > 0 ? { tags } : {}),
    };

    await onSubmit(payload);
    if (mode === 'create') {
      reset({
        serviceName: '',
        websiteUrl: '',
        username: '',
        password: '',
        category: 'other',
        tagsInput: '',
        notes: '',
      });
    }
  };

  return (
    <form
      onSubmit={(event) => {
        void handleSubmit(handleValidSubmit)(event);
      }}
      noValidate
      className="space-y-5"
    >
      <div className="flex items-center gap-2 rounded-lg border border-border bg-surface p-3 text-xs text-muted-foreground">
        <Lock className="size-4 shrink-0 text-primary" aria-hidden="true" />
        <span>
          All Credential fields below are serialized and encrypted with{' '}
          <span className="font-mono">AES-256-GCM</span> in your browser before transmission.
        </span>
      </div>

      <FormErrorBanner message={submitError} />

      <div className="grid gap-4 sm:grid-cols-2">
        <FormTextField
          control={control}
          name="serviceName"
          label="Service Name"
          placeholder="e.g., GitHub"
          disabled={working}
          required
        />

        <FormSelectField
          control={control}
          name="category"
          label="Category"
          options={CATEGORY_OPTIONS}
          disabled={working}
        />
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <FormTextField
          control={control}
          name="websiteUrl"
          label="Website URL"
          type="url"
          placeholder="https://github.com"
          disabled={working}
        />

        <FormTextField
          control={control}
          name="username"
          label="Username or Email"
          placeholder="alice@example.com"
          autoComplete="off"
          disabled={working}
        />
      </div>

      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs text-muted-foreground">
            Use a unique password generated locally with browser CSPRNG.
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={working}
            onClick={() => setGeneratorOpen((prev) => !prev)}
          >
            <Dices className="size-3.5" aria-hidden="true" />
            {generatorOpen ? 'Hide Generator' : 'Generate Password'}
          </Button>
        </div>

        <FormPasswordField
          control={control}
          name="password"
          label="Password"
          autoComplete="off"
          placeholder="Enter or generate password"
          disabled={working}
        />

        {generatorOpen ? (
          <div className="space-y-3 rounded-lg border border-border bg-surface p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <Label htmlFor="inline-gen-length">Length: {genLength}</Label>
                <input
                  id="inline-gen-length"
                  type="range"
                  min={MIN_GENERATED_PASSWORD_LENGTH}
                  max={MAX_GENERATED_PASSWORD_LENGTH}
                  value={genLength}
                  onChange={(e) => setGenLength(Number(e.target.value))}
                  className="accent-primary"
                />
              </div>
              <Button type="button" size="sm" variant="secondary" onClick={handleGenerateInline}>
                <RefreshCw className="size-3.5" aria-hidden="true" />
                Fill Random Password
              </Button>
            </div>

            <div className="flex flex-wrap gap-4 text-xs">
              <label className="inline-flex items-center gap-2">
                <Checkbox checked={genUpper} onCheckedChange={(v) => setGenUpper(v === true)} />
                <span>Uppercase (A–Z)</span>
              </label>
              <label className="inline-flex items-center gap-2">
                <Checkbox checked={genLower} onCheckedChange={(v) => setGenLower(v === true)} />
                <span>Lowercase (a–z)</span>
              </label>
              <label className="inline-flex items-center gap-2">
                <Checkbox checked={genNumbers} onCheckedChange={(v) => setGenNumbers(v === true)} />
                <span>Numbers (0–9)</span>
              </label>
              <label className="inline-flex items-center gap-2">
                <Checkbox checked={genSymbols} onCheckedChange={(v) => setGenSymbols(v === true)} />
                <span>Symbols (!@#...)</span>
              </label>
            </div>

            {genError ? (
              <p role="alert" className="text-xs font-medium text-red-300">
                {genError}
              </p>
            ) : null}
          </div>
        ) : null}

        <PasswordStrengthMeter
          password={watchedPassword ?? ''}
          userInputs={[watchedService ?? '', watchedUsername ?? ''].filter(Boolean)}
        />
      </div>

      <FormTextField
        control={control}
        name="tagsInput"
        label="Tags"
        description="Optional comma-separated tags encrypted inside the Vault Item payload."
        placeholder="e.g., work, sso, primary"
        disabled={working}
      />

      <FormTextareaField
        control={control}
        name="notes"
        label="Private Notes"
        description="Optional private notes encrypted inside the Credential JSON (16 KiB item ciphertext ceiling)."
        placeholder="Recovery notes, security hints, or account instructions..."
        disabled={working}
      />

      <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-border/60 pt-4">
        <Button type="button" variant="outline" disabled={working} onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" loading={working}>
          {submitLabel}
        </Button>
      </div>
    </form>
  );
}
