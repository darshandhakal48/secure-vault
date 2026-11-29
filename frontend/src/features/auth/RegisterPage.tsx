import { zodResolver } from '@hookform/resolvers/zod';
import { AlertTriangle, UserPlus } from 'lucide-react';
import { useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';
import { Link, useNavigate } from 'react-router-dom';

import { APP_ROUTES } from '@/app/router/route-config';
import { PasswordStrengthMeter } from '@/components/crypto';
import { notify } from '@/components/feedback';
import { FormErrorBanner, FormPasswordField, FormTextField } from '@/components/forms';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardFooter, CardHeader } from '@/components/ui/card';
import { useDocumentTitle } from '@/hooks';
import { authApi, normalizeApiError } from '@/lib/api';
import { registerFormSchema, type RegisterFormValues } from '@/lib/validation';

/** Public Regular User registration page backed by `POST /api/v1/auth/register`. */
export function RegisterPage() {
  useDocumentTitle('Create Account');
  const navigate = useNavigate();

  const [submitError, setSubmitError] = useState<{
    readonly message: string;
    readonly requestId?: string | undefined;
  } | null>(null);

  const {
    control,
    handleSubmit,
    reset,
    formState: { isSubmitting },
  } = useForm<RegisterFormValues>({
    resolver: zodResolver(registerFormSchema),
    defaultValues: {
      email: '',
      password: '',
      confirmPassword: '',
    },
  });

  const watchedEmail = useWatch({ control, name: 'email' });
  const watchedPassword = useWatch({ control, name: 'password' });

  const onSubmit = async (values: RegisterFormValues): Promise<void> => {
    setSubmitError(null);

    try {
      await authApi.register({
        email: values.email,
        password: values.password,
      });

      reset({ email: '', password: '', confirmPassword: '' });

      notify.success('Account created', {
        description: 'Sign in with your email and Account Password to verify access.',
      });

      void navigate(APP_ROUTES.login, {
        replace: true,
        state: { justRegistered: true },
      });
    } catch (err) {
      const normalized = normalizeApiError(err);
      let message = normalized.message;
      if (normalized.isConflict) {
        message = 'An Account with that email address already exists.';
      } else if (normalized.isRateLimited) {
        message = 'Too many registration requests. Wait briefly before trying again.';
      }
      setSubmitError({
        message,
        requestId: normalized.requestId,
      });
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="mb-1 flex items-center gap-2.5">
          <div className="flex size-9 items-center justify-center rounded-lg border border-primary/30 bg-primary/15 text-primary">
            <UserPlus className="size-4" aria-hidden="true" />
          </div>
          <span className="text-xs font-medium text-muted-foreground">Regular User Sign Up</span>
        </div>
        <h1 className="text-xl font-semibold tracking-tight text-card-foreground">
          Create SecureVault Account
        </h1>
        <CardDescription>
          Register with your Account Email and a strong Account Password (12–128 characters). You
          will establish your separate Vault Master Password after signing in.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4 pt-0">
        <div className="flex items-start gap-2.5 rounded-lg border border-border bg-surface p-3 text-xs leading-relaxed text-muted-foreground">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-300" aria-hidden="true" />
          <div>
            <p className="font-semibold text-foreground">No Password Recovery in v1</p>
            <p className="mt-0.5">
              SecureVault does not offer Account Password email resets or Vault Master Password
              recovery. You will confirm this Account Password again on the sign-in screen.
            </p>
          </div>
        </div>

        <FormErrorBanner message={submitError?.message} requestId={submitError?.requestId} />

        <form
          onSubmit={(event) => {
            void handleSubmit(onSubmit)(event);
          }}
          noValidate
          className="space-y-4"
        >
          <FormTextField
            control={control}
            name="email"
            label="Account Email"
            type="email"
            autoComplete="email"
            placeholder="alice@example.com"
            disabled={isSubmitting}
            required
          />

          <FormPasswordField
            control={control}
            name="password"
            label="Account Password"
            autoComplete="new-password"
            description="Used strictly to authenticate your Account Session (minimum 12 characters)."
            placeholder="Minimum 12 characters"
            disabled={isSubmitting}
            required
          />

          {watchedPassword ? (
            <PasswordStrengthMeter
              password={watchedPassword}
              userInputs={watchedEmail ? [watchedEmail] : []}
            />
          ) : null}

          <FormPasswordField
            control={control}
            name="confirmPassword"
            label="Confirm Account Password"
            autoComplete="new-password"
            placeholder="Re-enter your Account Password"
            disabled={isSubmitting}
            required
          />

          <Button type="submit" className="w-full" loading={isSubmitting}>
            Create Account
          </Button>
        </form>
      </CardContent>

      <CardFooter className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-4 text-xs">
        <span className="text-muted-foreground">Already have an Account?</span>
        <Link
          to={APP_ROUTES.login}
          className="font-medium text-primary hover:underline focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:outline-none"
        >
          Sign in
        </Link>
      </CardFooter>
    </Card>
  );
}

export default RegisterPage;
