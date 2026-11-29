import { useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';

import { cn } from '@/lib/utils';

import { IconButton } from './icon-button';
import { Input, type InputProps } from './input';

export interface PasswordInputProps extends Omit<InputProps, 'type'> {
  readonly showLabel?: string;
  readonly hideLabel?: string;
  readonly allowReveal?: boolean;
}

/** Masked-by-default password field with an accessible visibility toggle. */
export function PasswordInput({
  className,
  showLabel = 'Show password',
  hideLabel = 'Hide password',
  allowReveal = true,
  disabled,
  ...props
}: PasswordInputProps) {
  const [revealed, setRevealed] = useState(false);

  return (
    <div data-slot="password-input-wrapper" className="relative flex w-full items-center">
      <Input
        type={revealed ? 'text' : 'password'}
        disabled={disabled}
        autoComplete={props.autoComplete ?? 'off'}
        spellCheck={false}
        className={cn(allowReveal && 'pr-10', className)}
        {...props}
      />
      {allowReveal ? (
        <IconButton
          label={revealed ? hideLabel : showLabel}
          variant="ghost"
          disabled={disabled}
          aria-pressed={revealed}
          onClick={() => setRevealed((prev) => !prev)}
          className="absolute right-1 size-7 text-muted-foreground hover:text-foreground"
        >
          {revealed ? (
            <EyeOff className="size-4" aria-hidden="true" />
          ) : (
            <Eye className="size-4" aria-hidden="true" />
          )}
        </IconButton>
      ) : null}
    </div>
  );
}
