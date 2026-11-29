import type { ComponentProps } from 'react';
import { Avatar as RadixAvatar } from 'radix-ui';

import { cn } from '@/lib/utils';

export function Avatar({ className, ...props }: ComponentProps<typeof RadixAvatar.Root>) {
  return (
    <RadixAvatar.Root
      data-slot="avatar"
      className={cn(
        'relative flex size-8 shrink-0 overflow-hidden rounded-full border border-border bg-secondary',
        className,
      )}
      {...props}
    />
  );
}

export function AvatarImage({ className, ...props }: ComponentProps<typeof RadixAvatar.Image>) {
  return (
    <RadixAvatar.Image
      data-slot="avatar-image"
      className={cn('aspect-square size-full object-cover', className)}
      {...props}
    />
  );
}

export function AvatarFallback({
  className,
  ...props
}: ComponentProps<typeof RadixAvatar.Fallback>) {
  return (
    <RadixAvatar.Fallback
      data-slot="avatar-fallback"
      className={cn(
        'flex size-full items-center justify-center rounded-full bg-primary/20 text-xs font-semibold text-primary',
        className,
      )}
      {...props}
    />
  );
}
