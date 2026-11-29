import type { ComponentProps } from 'react';
import { cva, type VariantProps } from 'class-variance-authority';

import { cn } from '@/lib/utils';

const inputVariants = cva(
  'flex h-9 w-full min-w-0 rounded-md border bg-input/60 px-3 py-1.5 text-sm text-foreground shadow-xs transition-[color,border-color,box-shadow] duration-150 outline-none placeholder:text-muted-foreground/80 focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/60 disabled:cursor-not-allowed disabled:bg-muted/40 disabled:opacity-60 read-only:cursor-default read-only:bg-muted/30 read-only:text-muted-foreground',
  {
    variants: {
      variant: {
        default: 'border-border',
        error:
          'border-destructive/80 focus-visible:border-destructive focus-visible:ring-destructive/60',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  },
);

export interface InputProps extends ComponentProps<'input'>, VariantProps<typeof inputVariants> {
  readonly invalid?: boolean;
}

export function Input({
  className,
  type = 'text',
  variant,
  invalid,
  'aria-invalid': ariaInvalid,
  ...props
}: InputProps) {
  const isInvalid = Boolean(invalid) || ariaInvalid === true || ariaInvalid === 'true';
  const resolvedVariant = isInvalid ? 'error' : variant;

  return (
    <input
      data-slot="input"
      type={type}
      aria-invalid={isInvalid || undefined}
      className={cn(inputVariants({ variant: resolvedVariant }), className)}
      {...props}
    />
  );
}
