import type { ComponentProps } from 'react';

import { Button, type ButtonProps } from './button';

export interface IconButtonProps extends Omit<ButtonProps, 'size' | 'aria-label'> {
  readonly label: string;
}

/** Accessible icon-only button requiring an explicit `label` for screen readers. */
export function IconButton({ label, title, ...props }: IconButtonProps) {
  return <Button size="icon" aria-label={label} title={title ?? label} {...props} />;
}

export type IconButtonHTMLProps = ComponentProps<'button'>;
