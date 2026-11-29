import { Navigate, Outlet, useLocation } from 'react-router-dom';

import { useAuth } from '@/app/providers';
import { PageLoadingState } from '@/components/feedback';
import type { UserRole } from '@/lib/api';

import { APP_ROUTES, getDefaultHomeForRole } from './route-config';

/** Guard requiring an active server-verified Session before rendering protected outlets. */
export function ProtectedRoute() {
  const { status, isAuthenticated } = useAuth();
  const location = useLocation();

  if (status === 'loading') {
    return <PageLoadingState />;
  }

  if (!isAuthenticated) {
    return (
      <Navigate
        to={APP_ROUTES.login}
        replace
        state={{ from: `${location.pathname}${location.search}` }}
      />
    );
  }

  return <Outlet />;
}

export interface RoleRouteProps {
  readonly allowedRoles: readonly UserRole[];
}

/** Strict role barrier separating Regular User (`/app/*`) and Administrator (`/admin/*`) routes. */
export function RoleRoute({ allowedRoles }: RoleRouteProps) {
  const { status, user } = useAuth();

  if (status === 'loading') {
    return <PageLoadingState />;
  }

  if (!user) {
    return <Navigate to={APP_ROUTES.login} replace />;
  }

  if (!allowedRoles.includes(user.role)) {
    return <Navigate to={getDefaultHomeForRole(user.role)} replace />;
  }

  return <Outlet />;
}

/** Prevents authenticated Users from landing on `/login` or `/register` without redirect loops. */
export function GuestOnlyRoute() {
  const { status, isAuthenticated, user } = useAuth();

  if (status === 'loading') {
    return <PageLoadingState />;
  }

  if (isAuthenticated && user) {
    return <Navigate to={getDefaultHomeForRole(user.role)} replace />;
  }

  return <Outlet />;
}
