import type { ReactNode } from 'react';
import { AlertTriangle, Lock, RefreshCw, ShieldAlert, WifiOff } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

export type ErrorStateKind = 'inline' | 'form' | 'page' | 'network' | 'unauthorized' | 'generic';

export interface ErrorStateProps {
  readonly kind?: ErrorStateKind | undefined;
  readonly title?: string | undefined;
  readonly message: string;
  readonly requestId?: string | undefined;
  readonly onRetry?: (() => void) | undefined;
  readonly retryLabel?: string | undefined;
  readonly action?: ReactNode | undefined;
  readonly className?: string | undefined;
}

const DEFAULT_TITLES: Record<ErrorStateKind, string> = {
  inline: 'Validation issue',
  form: 'Unable to submit form',
  page: 'Unable to load view',
  network: 'Network connection unavailable',
  unauthorized: 'Authentication required',
  generic: 'Something went wrong',
};

function renderKindIcon(kind: ErrorStateKind) {
  switch (kind) {
    case 'network':
      return <WifiOff className="size-5 text-amber-300" aria-hidden="true" />;
    case 'unauthorized':
      return <Lock className="size-5 text-red-300" aria-hidden="true" />;
    case 'page':
      return <ShieldAlert className="size-5 text-red-300" aria-hidden="true" />;
    default:
      return <AlertTriangle className="size-5 text-red-300" aria-hidden="true" />;
  }
}

/** Normalized recoverable error display supporting inline, form, network, unauthorized, and page states. */
export function ErrorState({
  kind = 'generic',
  title,
  message,
  requestId,
  onRetry,
  retryLabel = 'Try again',
  action,
  className,
}: ErrorStateProps) {
  const resolvedTitle = title ?? DEFAULT_TITLES[kind];

  if (kind === 'inline') {
    return (
      <p
        data-slot="error-state-inline"
        role="alert"
        className={cn('flex items-center gap-1.5 text-xs font-medium text-red-300', className)}
      >
        <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
        <span>{message}</span>
      </p>
    );
  }

  return (
    <div
      data-slot="error-state"
      role="alert"
      className={cn(
        'flex flex-col items-start gap-4 rounded-xl border border-destructive/35 bg-destructive/10 p-5 text-foreground sm:flex-row sm:items-center sm:justify-between',
        kind === 'page' && 'mx-auto my-8 max-w-xl',
        className,
      )}
    >
      <div className="flex items-start gap-3">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-lg border border-destructive/30 bg-card">
          {renderKindIcon(kind)}
        </div>
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-foreground">{resolvedTitle}</h2>
          <p className="text-sm leading-relaxed text-muted-foreground">{message}</p>
          {requestId ? (
            <p className="font-mono text-xs text-muted-foreground">Request ID: {requestId}</p>
          ) : null}
        </div>
      </div>

      {onRetry || action ? (
        <div className="flex shrink-0 items-center gap-2">
          {onRetry ? (
            <Button variant="outline" size="sm" onClick={onRetry}>
              <RefreshCw className="size-3.5" aria-hidden="true" />
              {retryLabel}
            </Button>
          ) : null}
          {action}
        </div>
      ) : null}
    </div>
  );
}
