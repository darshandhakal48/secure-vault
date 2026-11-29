import type { ComponentProps } from 'react';

import { cn } from '@/lib/utils';

export interface SpinnerProps extends ComponentProps<'span'> {
  readonly size?: 'sm' | 'md' | 'lg';
  readonly label?: string;
  readonly decorative?: boolean;
}

const SIZE_CLASSES: Record<NonNullable<SpinnerProps['size']>, string> = {
  sm: 'size-3.5 border-[1.75px]',
  md: 'size-5 border-2',
  lg: 'size-7 border-[2.5px]',
};

export function Spinner({
  className,
  size = 'md',
  label = 'Loading',
  decorative = false,
  ...props
}: SpinnerProps) {
  return (
    <span
      data-slot="spinner"
      role={decorative ? undefined : 'status'}
      aria-hidden={decorative || undefined}
      aria-label={decorative ? undefined : label}
      className={cn('inline-flex items-center justify-center', className)}
      {...props}
    >
      <span
        aria-hidden="true"
        className={cn(
          'inline-block animate-spin rounded-full border-current border-t-transparent',
          SIZE_CLASSES[size],
        )}
      />
      {!decorative ? <span className="sr-only">{label}</span> : null}
    </span>
  );
}
