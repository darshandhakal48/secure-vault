import { Skeleton } from '@/components/ui/skeleton';
import { Spinner } from '@/components/ui/spinner';
import { cn } from '@/lib/utils';

export interface LoadingStateProps {
  readonly label?: string | undefined;
  readonly description?: string | undefined;
  readonly className?: string | undefined;
}

/** Full-viewport or main-region centered loading indicator used during initial session resolution. */
export function PageLoadingState({
  label = 'Verifying session…',
  description = 'Checking authentication status with SecureVault.',
  className,
}: LoadingStateProps) {
  return (
    <div
      data-slot="page-loading-state"
      role="status"
      aria-live="polite"
      className={cn(
        'flex min-h-[60vh] flex-col items-center justify-center gap-3 px-4 py-12 text-center',
        className,
      )}
    >
      <div className="flex size-11 items-center justify-center rounded-xl border border-border bg-card text-primary">
        <Spinner size="md" decorative />
      </div>
      <div className="space-y-1">
        <p className="text-sm font-medium text-foreground">{label}</p>
        {description ? <p className="text-xs text-muted-foreground">{description}</p> : null}
      </div>
    </div>
  );
}

/** Inline or panel-level loading state for asynchronous data sections. */
export function SectionLoadingState({
  label = 'Loading content…',
  className,
}: Pick<LoadingStateProps, 'label' | 'className'>) {
  return (
    <div
      data-slot="section-loading-state"
      role="status"
      aria-live="polite"
      className={cn(
        'flex items-center justify-center gap-3 rounded-xl border border-border/80 bg-card/60 px-6 py-10 text-sm text-muted-foreground',
        className,
      )}
    >
      <Spinner size="sm" decorative />
      <span>{label}</span>
    </div>
  );
}

export interface CardSkeletonGridProps {
  readonly count?: number | undefined;
  readonly className?: string | undefined;
}

/** Accessible skeleton card grid preserving layout stability during loading. */
export function CardSkeletonGrid({ count = 3, className }: CardSkeletonGridProps) {
  return (
    <div
      data-slot="card-skeleton-grid"
      aria-busy="true"
      aria-label="Loading layout preview"
      className={cn('grid gap-4 md:grid-cols-3', className)}
    >
      {Array.from({ length: count }).map((_, idx) => (
        <div key={idx} className="space-y-3 rounded-xl border border-border/80 bg-card p-6">
          <Skeleton className="h-4 w-24" />
          <Skeleton className="h-6 w-3/4" />
          <Skeleton className="h-14 w-full" />
        </div>
      ))}
    </div>
  );
}
