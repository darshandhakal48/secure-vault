import { useMemo } from 'react';

import { Badge } from '@/components/ui/badge';
import { evaluatePasswordStrength } from '@/lib/crypto';
import { cn } from '@/lib/utils';

export interface PasswordStrengthMeterProps {
  readonly password: string;
  readonly userInputs?: readonly string[] | undefined;
  readonly className?: string | undefined;
}

const SCORE_METADATA: Record<
  0 | 1 | 2 | 3 | 4,
  {
    readonly label: string;
    readonly badgeVariant: 'destructive' | 'warning' | 'info' | 'success';
    readonly barColor: string;
  }
> = {
  0: { label: 'Very Weak (0/4)', badgeVariant: 'destructive', barColor: 'bg-destructive' },
  1: { label: 'Weak (1/4)', badgeVariant: 'destructive', barColor: 'bg-destructive' },
  2: { label: 'Fair (2/4)', badgeVariant: 'warning', barColor: 'bg-warning' },
  3: { label: 'Good (3/4)', badgeVariant: 'info', barColor: 'bg-info' },
  4: { label: 'Strong (4/4)', badgeVariant: 'success', barColor: 'bg-success' },
};

/**
 * Offline password strength estimator powered locally by `@zxcvbn-ts`.
 * Explicitly distinguishes heuristic guessability from server/account authentication security.
 */
export function PasswordStrengthMeter({
  password,
  userInputs = [],
  className,
}: PasswordStrengthMeterProps) {
  const result = useMemo(() => {
    if (!password) {
      return null;
    }
    return evaluatePasswordStrength(password, userInputs);
  }, [password, userInputs]);

  if (!result) {
    return (
      <p className={cn('text-xs text-muted-foreground', className)}>
        Enter a password to evaluate offline strength with{' '}
        <span className="font-mono">@zxcvbn-ts</span>.
      </p>
    );
  }

  const meta = SCORE_METADATA[result.score];
  const filledSegments = result.score + 1;

  return (
    <div
      data-slot="password-strength-meter"
      className={cn('space-y-2 rounded-lg border border-border/80 bg-surface/60 p-3', className)}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">
          Estimated Strength (Offline)
        </span>
        <Badge variant={meta.badgeVariant}>{meta.label}</Badge>
      </div>

      <div className="grid grid-cols-5 gap-1.5" aria-hidden="true">
        {Array.from({ length: 5 }).map((_, index) => (
          <div
            key={index}
            className={cn(
              'h-1.5 rounded-full transition-colors',
              index < filledSegments ? meta.barColor : 'bg-muted',
            )}
          />
        ))}
      </div>

      <div className="space-y-1 text-xs text-muted-foreground">
        <p>
          Estimated offline slow-hash crack time:{' '}
          <span className="font-medium text-foreground">{result.crackTimeDisplay}</span>
        </p>
        {result.warning ? <p className="text-amber-300">{result.warning}</p> : null}
        {result.suggestions.length > 0 ? (
          <p className="leading-relaxed">{result.suggestions[0]}</p>
        ) : null}
      </div>
    </div>
  );
}
