import type { ComponentProps } from 'react';
import { Label as RadixLabel } from 'radix-ui';

import { cn } from '@/lib/utils';

export interface LabelProps extends ComponentProps<typeof RadixLabel.Root> {
  readonly required?: boolean;
}

export function Label({ className, required = false, children, ...props }: LabelProps) {
  return (
    <RadixLabel.Root
      data-slot="label"
      className={cn(
        'inline-flex items-center gap-1 text-sm leading-none font-medium text-foreground select-none peer-disabled:cursor-not-allowed peer-disabled:opacity-60',
        className,
      )}
      {...props}
    >
      {children}
      {required ? (
        <span aria-hidden="true" className="text-destructive">
          *
        </span>
      ) : null}
    </RadixLabel.Root>
  );
}
