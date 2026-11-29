import { zodResolver } from '@hookform/resolvers/zod';
import { Info, Lock } from 'lucide-react';
import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { Link, useLocation, useNavigate } from 'react-router-dom';

import { useAuth, type AuthSessionNotice } from '@/app/providers';
import { APP_ROUTES, getDefaultHomeForRole } from '@/app/router/route-config';
import { notify } from '@/components/feedback';
import { FormErrorBanner, FormPasswordField, FormTextField } from '@/components/forms';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardFooter, CardHeader } from '@/components/ui/card';
import { useDocumentTitle } from '@/hooks';
import { authApi, normalizeApiError, type UserRole } from '@/lib/api';
import { loginFormSchema, type LoginFormValues } from '@/lib/validation';

interface LoginLocationState {
  readonly from?: string | undefined;
  readonly justRegistered?: boolean | undefined;
}

function getSafeRedirectTarget(rawFrom: string | undefined, role: UserRole): string {
  const defaultHome = getDefaultHomeForRole(role);
  if (!rawFrom || !rawFrom.startsWith('/') || rawFrom.startsWith('//')) {
    return defaultHome;
  }
  if (role === 'admin') {
    return rawFrom.startsWith('/admin') ? rawFrom : defaultHome;
  }
  return rawFrom.startsWith('/app') ? rawFrom : defaultHome;
}

function resolveSessionBanner(
  notice: AuthSessionNotice | null,
  justRegistered: boolean | undefined,
): { readonly title: string; readonly detail: string; readonly tone: 'warning' | 'info' } | null {
  if (justRegistered) {
    return {
      title: 'Account created',
      detail: 'Sign in with your Account Email and Account Password to confirm credentials.',
      tone: 'info',
    };
  }
  switch (notice) {
    case 'expired':
      return {
        title: 'Session ended',
        detail: 'Your Session expired or was revoked. Any unlocked Vault state has been cleared.',
        tone: 'warning',
      };
    case 'password_changed':
      return {
        title: 'Account Password updated',
        detail: 'All previous Sessions were revoked. Sign in again with your new Account Password.',
        tone: 'info',
      };
    case 'session_revoked':
      return {
        title: 'Current Session revoked',
        detail: 'Sign in again to start a fresh Session.',
        tone: 'info',
      };
    default:
      return null;
  }
}

/** Public Account sign-in page backed by `POST /api/v1/auth/login` (`HttpOnly` cookies). */
export function LoginPage() {
  useDocumentTitle('Sign In');
  const location = useLocation();
  const navigate = useNavigate();
  const { refreshSession, sessionNotice, clearSessionNotice } = useAuth();

  const state = (location.state as LoginLocationState | null) ?? null;
  const banner = resolveSessionBanner(sessionNotice, state?.justRegistered);

  const [submitError, setSubmitError] = useState<{
    readonly message: string;
    readonly requestId?: string | undefined;
  } | null>(null);

  const {
    control,
    handleSubmit,
    reset,
    formState: { isSubmitting },
  } = useForm<LoginFormValues>({
    resolver: zodResolver(loginFormSchema),
    defaultValues: {
      email: '',
      password: '',
    },
  });

  const onSubmit = async (values: LoginFormValues): Promise<void> => {
    setSubmitError(null);
    clearSessionNotice();

    try {
      const loginResult = await authApi.login({
        email: values.email,
        password: values.password,
      });

      reset({ email: values.email, password: '' });

      const me = await refreshSession();
      const effectiveRole = me?.role ?? loginResult.user.role;
      const target = getSafeRedirectTarget(state?.from, effectiveRole);

      notify.success('Signed in', {
        description:
          effectiveRole === 'admin'
            ? 'Authenticated as Administrator.'
            : 'Session active. Unlock or initialize your Vault to access Credentials.',
      });

      void navigate(target, { replace: true });
    } catch (err) {
      const normalized = normalizeApiError(err);
      let message = normalized.message;
      if (normalized.isUnauthorized) {
        message = 'Invalid email or Account Password, or the Account is deactivated.';
      } else if (normalized.isRateLimited) {
        message = 'Too many sign-in attempts. Wait briefly before trying again.';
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
            <Lock className="size-4" aria-hidden="true" />
          </div>
          <span className="text-xs font-medium text-muted-foreground">Account Authentication</span>
        </div>
        <h1 className="text-xl font-semibold tracking-tight text-card-foreground">
          Sign in to SecureVault
        </h1>
        <CardDescription>
          Enter your Account Email and Account Password. Your Master Password is requested only in
          the browser after sign-in.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4 pt-0">
        {banner ? (
          <div
            role="status"
            className={
              banner.tone === 'warning'
                ? 'flex items-start gap-2.5 rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs leading-relaxed text-amber-200'
                : 'flex items-start gap-2.5 rounded-lg border border-info/35 bg-info/10 p-3 text-xs leading-relaxed text-blue-200'
            }
          >
            <Info className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <div>
              <p className="font-semibold">{banner.title}</p>
              <p className="mt-0.5 text-muted-foreground">{banner.detail}</p>
            </div>
          </div>
        ) : null}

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
            autoComplete="current-password"
            placeholder="Enter your Account Password"
            disabled={isSubmitting}
            required
          />

          <Button type="submit" className="w-full" loading={isSubmitting}>
            Sign in
          </Button>
        </form>
      </CardContent>

      <CardFooter className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-4 text-xs">
        <span className="text-muted-foreground">Need a Regular User Account?</span>
        <Link
          to={APP_ROUTES.register}
          className="font-medium text-primary hover:underline focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:outline-none"
        >
          Create Account
        </Link>
      </CardFooter>
    </Card>
  );
}

export default LoginPage;
