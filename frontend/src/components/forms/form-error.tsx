import { AlertCircle } from 'lucide-react';

import { cn } from '@/lib/utils';

export interface FormErrorBannerProps {
  readonly message?: string | null | undefined;
  readonly requestId?: string | undefined;
  readonly className?: string | undefined;
}

/** Accessible inline form-level error summary omitting stack traces or secret inputs. */
export function FormErrorBanner({ message, requestId, className }: FormErrorBannerProps) {
  if (!message) {
    return null;
  }

  return (
    <div
      data-slot="form-error-banner"
      role="alert"
      className={cn(
        'flex items-start gap-2.5 rounded-lg border border-destructive/40 bg-destructive/12 px-3.5 py-2.5 text-sm text-red-200',
        className,
      )}
    >
      <AlertCircle className="mt-0.5 size-4 shrink-0 text-red-300" aria-hidden="true" />
      <div className="grid gap-1">
        <p className="leading-snug">{message}</p>
        {requestId ? (
          <p className="font-mono text-xs text-red-300/80">Request ID: {requestId}</p>
        ) : null}
      </div>
    </div>
  );
}
