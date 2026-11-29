import type { ReactNode } from 'react';
import { FolderOpen } from 'lucide-react';

import { cn } from '@/lib/utils';

export interface EmptyStateProps {
  readonly icon?: ReactNode | undefined;
  readonly title: string;
  readonly description: string;
  readonly action?: ReactNode | undefined;
  readonly className?: string | undefined;
}

/** Reusable accessible empty-state container with optional icon and primary action slot. */
export function EmptyState({ icon, title, description, action, className }: EmptyStateProps) {
  return (
    <div
      data-slot="empty-state"
      className={cn(
        'flex flex-col items-center justify-center rounded-xl border border-dashed border-border bg-surface/50 px-6 py-12 text-center',
        className,
      )}
    >
      <div className="mb-4 flex size-11 items-center justify-center rounded-xl border border-border bg-card text-muted-foreground">
        {icon ?? <FolderOpen className="size-5" aria-hidden="true" />}
      </div>
      <h2 className="text-base font-semibold tracking-tight text-foreground">{title}</h2>
      <p className="mt-1.5 max-w-md text-sm leading-relaxed text-muted-foreground">{description}</p>
      {action ? (
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2">{action}</div>
      ) : null}
    </div>
  );
}
