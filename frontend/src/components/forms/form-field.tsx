import { useId, type ReactNode } from 'react';

import { Label } from '@/components/ui/label';
import { cn } from '@/lib/utils';

export interface FormFieldRenderArgs {
  readonly id: string;
  readonly descriptionId: string | undefined;
  readonly errorId: string | undefined;
  readonly describedBy: string | undefined;
  readonly invalid: boolean;
}

export interface FormFieldProps {
  readonly label: string;
  readonly description?: string | undefined;
  readonly error?: string | undefined;
  readonly required?: boolean | undefined;
  readonly className?: string | undefined;
  readonly htmlFor?: string | undefined;
  readonly children: (args: FormFieldRenderArgs) => ReactNode;
}

/** Accessible form field wrapper linking label, hint description, and validation error via ARIA IDs. */
export function FormField({
  label,
  description,
  error,
  required = false,
  className,
  htmlFor,
  children,
}: FormFieldProps) {
  const generatedId = useId();
  const id = htmlFor ?? generatedId;
  const descriptionId = description ? `${id}-description` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedByParts = [descriptionId, errorId].filter(
    (part): part is string => part !== undefined,
  );
  const describedBy = describedByParts.length > 0 ? describedByParts.join(' ') : undefined;
  const invalid = Boolean(error);

  return (
    <div data-slot="form-field" className={cn('grid gap-1.5', className)}>
      <Label htmlFor={id} required={required}>
        {label}
      </Label>
      {children({ id, descriptionId, errorId, describedBy, invalid })}
      {description ? (
        <p id={descriptionId} className="text-xs leading-relaxed text-muted-foreground">
          {description}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} role="alert" className="text-xs leading-relaxed font-medium text-red-300">
          {error}
        </p>
      ) : null}
    </div>
  );
}
