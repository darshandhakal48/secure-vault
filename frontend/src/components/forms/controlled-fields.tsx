import { Controller, type Control, type FieldPath, type FieldValues } from 'react-hook-form';

import { Checkbox } from '@/components/ui/checkbox';
import { Input, type InputProps } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { PasswordInput, type PasswordInputProps } from '@/components/ui/password-input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Textarea, type TextareaProps } from '@/components/ui/textarea';
import { cn } from '@/lib/utils';

import { FormField } from './form-field';

interface ControlledBaseProps<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
> {
  readonly control: Control<TFieldValues>;
  readonly name: TName;
  readonly label: string;
  readonly description?: string | undefined;
  readonly required?: boolean | undefined;
  readonly disabled?: boolean | undefined;
  readonly className?: string | undefined;
}

export interface FormTextFieldProps<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>
  extends
    ControlledBaseProps<TFieldValues, TName>,
    Omit<
      InputProps,
      | 'name'
      | 'value'
      | 'defaultValue'
      | 'onChange'
      | 'onBlur'
      | 'disabled'
      | 'className'
      | 'required'
    > {
  readonly inputClassName?: string | undefined;
}

export function FormTextField<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>({
  control,
  name,
  label,
  description,
  required,
  disabled,
  className,
  inputClassName,
  ...inputProps
}: FormTextFieldProps<TFieldValues, TName>) {
  return (
    <Controller
      control={control}
      name={name}
      render={({ field, fieldState }) => (
        <FormField
          label={label}
          description={description}
          error={fieldState.error?.message}
          required={required}
          className={className}
        >
          {({ id, describedBy, invalid }) => (
            <Input
              {...inputProps}
              id={id}
              name={field.name}
              value={typeof field.value === 'string' ? field.value : ''}
              onChange={field.onChange}
              onBlur={field.onBlur}
              ref={field.ref}
              disabled={Boolean(disabled)}
              invalid={invalid}
              aria-describedby={describedBy}
              className={inputClassName}
            />
          )}
        </FormField>
      )}
    />
  );
}

export interface FormPasswordFieldProps<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>
  extends
    ControlledBaseProps<TFieldValues, TName>,
    Omit<
      PasswordInputProps,
      | 'name'
      | 'value'
      | 'defaultValue'
      | 'onChange'
      | 'onBlur'
      | 'disabled'
      | 'className'
      | 'required'
    > {
  readonly inputClassName?: string | undefined;
}

export function FormPasswordField<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>({
  control,
  name,
  label,
  description,
  required,
  disabled,
  className,
  inputClassName,
  ...passwordProps
}: FormPasswordFieldProps<TFieldValues, TName>) {
  return (
    <Controller
      control={control}
      name={name}
      render={({ field, fieldState }) => (
        <FormField
          label={label}
          description={description}
          error={fieldState.error?.message}
          required={required}
          className={className}
        >
          {({ id, describedBy, invalid }) => (
            <PasswordInput
              {...passwordProps}
              id={id}
              name={field.name}
              value={typeof field.value === 'string' ? field.value : ''}
              onChange={field.onChange}
              onBlur={field.onBlur}
              ref={field.ref}
              disabled={Boolean(disabled)}
              invalid={invalid}
              aria-describedby={describedBy}
              className={inputClassName}
            />
          )}
        </FormField>
      )}
    />
  );
}

export interface FormTextareaFieldProps<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>
  extends
    ControlledBaseProps<TFieldValues, TName>,
    Omit<
      TextareaProps,
      | 'name'
      | 'value'
      | 'defaultValue'
      | 'onChange'
      | 'onBlur'
      | 'disabled'
      | 'className'
      | 'required'
    > {
  readonly inputClassName?: string | undefined;
}

export function FormTextareaField<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>({
  control,
  name,
  label,
  description,
  required,
  disabled,
  className,
  inputClassName,
  ...textareaProps
}: FormTextareaFieldProps<TFieldValues, TName>) {
  return (
    <Controller
      control={control}
      name={name}
      render={({ field, fieldState }) => (
        <FormField
          label={label}
          description={description}
          error={fieldState.error?.message}
          required={required}
          className={className}
        >
          {({ id, describedBy, invalid }) => (
            <Textarea
              {...textareaProps}
              id={id}
              name={field.name}
              value={typeof field.value === 'string' ? field.value : ''}
              onChange={field.onChange}
              onBlur={field.onBlur}
              ref={field.ref}
              disabled={Boolean(disabled)}
              invalid={invalid}
              aria-describedby={describedBy}
              className={inputClassName}
            />
          )}
        </FormField>
      )}
    />
  );
}

export interface SelectOptionItem {
  readonly label: string;
  readonly value: string;
}

export interface FormSelectFieldProps<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
> extends ControlledBaseProps<TFieldValues, TName> {
  readonly options: readonly SelectOptionItem[];
  readonly placeholder?: string | undefined;
}

export function FormSelectField<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>({
  control,
  name,
  label,
  description,
  required,
  disabled,
  className,
  options,
  placeholder = 'Select an option',
}: FormSelectFieldProps<TFieldValues, TName>) {
  return (
    <Controller
      control={control}
      name={name}
      render={({ field, fieldState }) => (
        <FormField
          label={label}
          description={description}
          error={fieldState.error?.message}
          required={required}
          className={className}
        >
          {({ id, describedBy, invalid }) => (
            <Select
              value={typeof field.value === 'string' ? field.value : ''}
              onValueChange={field.onChange}
              disabled={Boolean(disabled)}
            >
              <SelectTrigger
                id={id}
                aria-invalid={invalid || undefined}
                aria-describedby={describedBy}
              >
                <SelectValue placeholder={placeholder} />
              </SelectTrigger>
              <SelectContent>
                {options.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
        </FormField>
      )}
    />
  );
}

export function FormCheckboxField<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>({
  control,
  name,
  label,
  description,
  disabled,
  className,
}: ControlledBaseProps<TFieldValues, TName>) {
  return (
    <Controller
      control={control}
      name={name}
      render={({ field, fieldState }) => {
        const controlId = `checkbox-${String(field.name)}`;
        const errorMsg = fieldState.error?.message;
        return (
          <div data-slot="form-checkbox-field" className={cn('grid gap-1.5', className)}>
            <div className="flex items-start gap-2.5">
              <Checkbox
                id={controlId}
                checked={Boolean(field.value)}
                onCheckedChange={(checked) => field.onChange(checked === true)}
                onBlur={field.onBlur}
                disabled={Boolean(disabled)}
                aria-invalid={Boolean(errorMsg) || undefined}
                className="mt-0.5"
              />
              <div className="grid gap-1">
                <Label htmlFor={controlId}>{label}</Label>
                {description ? (
                  <p className="text-xs leading-relaxed text-muted-foreground">{description}</p>
                ) : null}
              </div>
            </div>
            {errorMsg ? (
              <p role="alert" className="text-xs leading-relaxed font-medium text-red-300">
                {errorMsg}
              </p>
            ) : null}
          </div>
        );
      }}
    />
  );
}

export function FormSwitchField<
  TFieldValues extends FieldValues,
  TName extends FieldPath<TFieldValues>,
>({
  control,
  name,
  label,
  description,
  disabled,
  className,
}: ControlledBaseProps<TFieldValues, TName>) {
  return (
    <Controller
      control={control}
      name={name}
      render={({ field }) => {
        const controlId = `switch-${String(field.name)}`;
        return (
          <div
            data-slot="form-switch-field"
            className={cn(
              'flex items-center justify-between gap-4 rounded-lg border border-border/80 bg-surface/60 px-3.5 py-2.5',
              className,
            )}
          >
            <div className="grid gap-0.5">
              <Label htmlFor={controlId}>{label}</Label>
              {description ? (
                <p className="text-xs leading-relaxed text-muted-foreground">{description}</p>
              ) : null}
            </div>
            <Switch
              id={controlId}
              checked={Boolean(field.value)}
              onCheckedChange={field.onChange}
              onBlur={field.onBlur}
              disabled={Boolean(disabled)}
            />
          </div>
        );
      }}
    />
  );
}
