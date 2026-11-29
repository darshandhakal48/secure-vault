import { Copy, Dices, Eye, EyeOff, Plus, RefreshCw, ShieldCheck } from 'lucide-react';
import { useCallback, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { useVaultSession, useVaultState } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { PasswordStrengthMeter } from '@/components/crypto';
import { notify } from '@/components/feedback';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { useDocumentTitle } from '@/hooks';
import { copyWithOptionalAutoClear } from '@/lib/clipboard';
import {
  DEFAULT_GENERATED_PASSWORD_LENGTH,
  generatePassword,
  isCryptoError,
  MAX_GENERATED_PASSWORD_LENGTH,
  MIN_GENERATED_PASSWORD_LENGTH,
  type GeneratedPasswordResult,
} from '@/lib/crypto';

interface GeneratorConfig {
  readonly length: number;
  readonly uppercase: boolean;
  readonly lowercase: boolean;
  readonly numbers: boolean;
  readonly symbols: boolean;
}

const DEFAULT_CONFIG: GeneratorConfig = {
  length: DEFAULT_GENERATED_PASSWORD_LENGTH,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
};

function tryGenerate(config: GeneratorConfig): {
  readonly result: GeneratedPasswordResult | null;
  readonly error: string | null;
} {
  try {
    return {
      result: generatePassword(config),
      error: null,
    };
  } catch (err) {
    return {
      result: null,
      error: isCryptoError(err) ? err.message : 'Unable to generate password with these options.',
    };
  }
}

/** Browser-local CSPRNG Password Generator (`/app/generator`) using rejection sampling and `@zxcvbn-ts`. */
export function PasswordGeneratorPage() {
  useDocumentTitle('Password Generator');
  const navigate = useNavigate();
  const { vaultState } = useVaultState();
  const { preferences } = useVaultSession();

  const [config, setConfig] = useState<GeneratorConfig>(DEFAULT_CONFIG);
  const [generation, setGeneration] = useState<{
    readonly result: GeneratedPasswordResult | null;
    readonly error: string | null;
  }>(() => tryGenerate(DEFAULT_CONFIG));
  const [masked, setMasked] = useState(false);

  const applyConfig = useCallback((nextConfig: GeneratorConfig): void => {
    setConfig(nextConfig);
    setGeneration(tryGenerate(nextConfig));
  }, []);

  const handleRegenerate = (): void => {
    setGeneration(tryGenerate(config));
  };

  const handleCopy = async (): Promise<void> => {
    const pwd = generation.result?.password;
    if (!pwd) {
      return;
    }
    const res = await copyWithOptionalAutoClear(pwd, preferences.clipboardClearSeconds);
    if (res.copied) {
      notify.success('Generated password copied', {
        description: res.scheduledAutoClear
          ? `Best-effort clear scheduled after ${preferences.clipboardClearSeconds}s.`
          : 'Clipboard contents remain accessible to other apps until overwritten.',
      });
    } else {
      notify.error('Clipboard access unavailable');
    }
  };

  const handleAddToVault = (): void => {
    const pwd = generation.result?.password;
    if (!pwd) {
      return;
    }
    void navigate(APP_ROUTES.appVaultNew, {
      state: { generatedPassword: pwd },
    });
  };

  const activePassword = generation.result?.password ?? '';

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <div className="flex size-9 items-center justify-center rounded-lg border border-primary/30 bg-primary/15 text-primary">
                <Dices className="size-4" aria-hidden="true" />
              </div>
              <CardTitle>CSPRNG Password Generator</CardTitle>
            </div>
            <Badge variant="info">100% Local Browser Crypto</Badge>
          </div>
          <CardDescription>
            Generates passwords strictly inside your browser using{' '}
            <span className="font-mono">crypto.getRandomValues()</span> with rejection sampling
            (zero modulo bias, zero server requests, and no automatic storage).
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-6">
          <div className="space-y-2 rounded-xl border border-border bg-surface p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-muted-foreground">
                Generated Password{' '}
                {generation.result ? `(charset: ${generation.result.charsetSize} chars)` : ''}
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  aria-pressed={masked}
                  aria-label={masked ? 'Show generated password' : 'Mask generated password'}
                  onClick={() => setMasked((prev) => !prev)}
                >
                  {masked ? (
                    <Eye className="size-3.5" aria-hidden="true" />
                  ) : (
                    <EyeOff className="size-3.5" aria-hidden="true" />
                  )}
                  <span>{masked ? 'Show' : 'Hide'}</span>
                </Button>
                <Button type="button" size="sm" variant="secondary" onClick={handleRegenerate}>
                  <RefreshCw className="size-3.5" aria-hidden="true" />
                  Regenerate
                </Button>
              </div>
            </div>

            {generation.error ? (
              <p role="alert" className="py-2 text-sm font-medium text-red-300">
                {generation.error}
              </p>
            ) : (
              <div
                data-testid="generated-password-output"
                className="rounded-lg border border-border/80 bg-background/70 px-3.5 py-3 font-mono text-base break-all text-foreground select-all"
              >
                {masked ? '•'.repeat(activePassword.length) : activePassword}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={!activePassword}
                onClick={() => {
                  void handleCopy();
                }}
              >
                <Copy className="size-3.5" aria-hidden="true" />
                Copy Password
              </Button>
              <Button type="button" size="sm" disabled={!activePassword} onClick={handleAddToVault}>
                <Plus className="size-3.5" aria-hidden="true" />
                Save to Vault
              </Button>
              {vaultState !== 'unlocked' ? (
                <span className="text-xs text-muted-foreground">
                  (Vault is {vaultState} — you will be asked to{' '}
                  {vaultState === 'uninitialized' ? 'initialize' : 'unlock'} before saving)
                </span>
              ) : null}
            </div>
          </div>

          <div className="space-y-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="generator-length-slider">
                  Password Length ({MIN_GENERATED_PASSWORD_LENGTH}–{MAX_GENERATED_PASSWORD_LENGTH})
                </Label>
                <Input
                  id="generator-length-input"
                  type="number"
                  aria-label="Password length number"
                  min={MIN_GENERATED_PASSWORD_LENGTH}
                  max={MAX_GENERATED_PASSWORD_LENGTH}
                  value={config.length}
                  onChange={(e) => {
                    const parsed = Number.parseInt(e.target.value, 10);
                    if (!Number.isNaN(parsed)) {
                      applyConfig({ ...config, length: parsed });
                    }
                  }}
                  className="w-20 text-center font-mono"
                />
              </div>
              <input
                id="generator-length-slider"
                type="range"
                aria-label="Password length slider"
                min={MIN_GENERATED_PASSWORD_LENGTH}
                max={MAX_GENERATED_PASSWORD_LENGTH}
                value={Math.min(
                  MAX_GENERATED_PASSWORD_LENGTH,
                  Math.max(MIN_GENERATED_PASSWORD_LENGTH, config.length),
                )}
                onChange={(e) => applyConfig({ ...config, length: Number(e.target.value) })}
                className="w-full accent-primary"
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="flex items-center justify-between rounded-lg border border-border bg-surface/60 px-3.5 py-2.5">
                <Label htmlFor="gen-upper">Uppercase (A–Z)</Label>
                <Switch
                  id="gen-upper"
                  checked={config.uppercase}
                  onCheckedChange={(checked) => applyConfig({ ...config, uppercase: checked })}
                />
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border bg-surface/60 px-3.5 py-2.5">
                <Label htmlFor="gen-lower">Lowercase (a–z)</Label>
                <Switch
                  id="gen-lower"
                  checked={config.lowercase}
                  onCheckedChange={(checked) => applyConfig({ ...config, lowercase: checked })}
                />
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border bg-surface/60 px-3.5 py-2.5">
                <Label htmlFor="gen-numbers">Numbers (0–9)</Label>
                <Switch
                  id="gen-numbers"
                  checked={config.numbers}
                  onCheckedChange={(checked) => applyConfig({ ...config, numbers: checked })}
                />
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border bg-surface/60 px-3.5 py-2.5">
                <Label htmlFor="gen-symbols">Symbols (!@#...)</Label>
                <Switch
                  id="gen-symbols"
                  checked={config.symbols}
                  onCheckedChange={(checked) => applyConfig({ ...config, symbols: checked })}
                />
              </div>
            </div>
          </div>

          <PasswordStrengthMeter password={activePassword} />

          <div className="flex items-start gap-2.5 rounded-lg border border-border/70 bg-surface/40 p-3 text-xs leading-relaxed text-muted-foreground">
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
            <p>
              Strength estimates reflect offline dictionary/pattern heuristics via{' '}
              <span className="font-mono">@zxcvbn-ts</span> and do not replace Account Session or
              Vault encryption protections.
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

export default PasswordGeneratorPage;
