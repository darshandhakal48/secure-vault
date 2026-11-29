import { lazy, Suspense } from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';

import { AppShell, PublicAuthLayout, PublicLayout } from '@/app/layouts';
import { AuthProvider, VaultStateProvider } from '@/app/providers';
import { AppToaster, ErrorBoundary, PageLoadingState } from '@/components/feedback';
import { TooltipProvider } from '@/components/ui/tooltip';

import { GuestOnlyRoute, ProtectedRoute, RoleRoute } from './guards';
import { APP_ROUTES } from './route-config';

const LandingPage = lazy(() => import('@/features/public/LandingPage'));
const SecurityArchitecturePage = lazy(() => import('@/features/public/SecurityArchitecturePage'));
const NotFoundPage = lazy(() => import('@/features/public/NotFoundPage'));
const LoginPage = lazy(() => import('@/features/auth/LoginPage'));
const RegisterPage = lazy(() => import('@/features/auth/RegisterPage'));
const DashboardPage = lazy(() => import('@/features/dashboard/DashboardPage'));
const VaultListPage = lazy(() => import('@/features/vault/VaultListPage'));
const VaultCreatePage = lazy(() => import('@/features/vault/VaultCreatePage'));
const VaultDetailPage = lazy(() => import('@/features/vault/VaultDetailPage'));
const PasswordGeneratorPage = lazy(() => import('@/features/generator/PasswordGeneratorPage'));
const SecurityHealthPage = lazy(() => import('@/features/security/SecurityHealthPage'));
const ActivityHistoryPage = lazy(() => import('@/features/activity/ActivityHistoryPage'));
const SettingsPage = lazy(() => import('@/features/settings/SettingsPage'));
const ProfilePage = lazy(() => import('@/features/profile/ProfilePage'));
const AdminDashboardPage = lazy(() => import('@/features/admin/AdminDashboardPage'));
const AdminUsersPage = lazy(() => import('@/features/admin/AdminUsersPage'));
const AdminSecurityEventsPage = lazy(() => import('@/features/admin/AdminSecurityEventsPage'));

/** Declarative application routes usable under both `BrowserRouter` and `MemoryRouter` tests. */
export function AppRoutes() {
  return (
    <Suspense fallback={<PageLoadingState label="Loading route…" description="" />}>
      <Routes>
        <Route element={<PublicLayout />}>
          <Route path={APP_ROUTES.home} element={<LandingPage />} />
          <Route path={APP_ROUTES.security} element={<SecurityArchitecturePage />} />
        </Route>

        <Route element={<GuestOnlyRoute />}>
          <Route element={<PublicAuthLayout />}>
            <Route path={APP_ROUTES.login} element={<LoginPage />} />
            <Route path={APP_ROUTES.register} element={<RegisterPage />} />
          </Route>
        </Route>

        <Route element={<ProtectedRoute />}>
          <Route element={<RoleRoute allowedRoles={['user']} />}>
            <Route element={<AppShell />}>
              <Route path={APP_ROUTES.appOverview} element={<DashboardPage />} />
              <Route path={APP_ROUTES.appVault} element={<VaultListPage />} />
              <Route path={APP_ROUTES.appVaultNew} element={<VaultCreatePage />} />
              <Route path={APP_ROUTES.appVaultDetail} element={<VaultDetailPage />} />
              <Route path={APP_ROUTES.appGenerator} element={<PasswordGeneratorPage />} />
              <Route path={APP_ROUTES.appSecurity} element={<SecurityHealthPage />} />
              <Route path={APP_ROUTES.appActivity} element={<ActivityHistoryPage />} />
              <Route path={APP_ROUTES.appSettings} element={<SettingsPage />} />
              <Route path={APP_ROUTES.appProfile} element={<ProfilePage />} />
            </Route>
          </Route>

          <Route element={<RoleRoute allowedRoles={['admin']} />}>
            <Route element={<AppShell />}>
              <Route path={APP_ROUTES.adminOverview} element={<AdminDashboardPage />} />
              <Route path={APP_ROUTES.adminUsers} element={<AdminUsersPage />} />
              <Route path={APP_ROUTES.adminSecurityEvents} element={<AdminSecurityEventsPage />} />
            </Route>
          </Route>
        </Route>

        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </Suspense>
  );
}

/** Root application router wrapped in ErrorBoundary, AuthProvider, VaultStateProvider, TooltipProvider, and Toaster. */
export function AppRouter() {
  return (
    <ErrorBoundary>
      <TooltipProvider>
        <AuthProvider>
          <VaultStateProvider>
            <BrowserRouter>
              <AppRoutes />
              <AppToaster />
            </BrowserRouter>
          </VaultStateProvider>
        </AuthProvider>
      </TooltipProvider>
    </ErrorBoundary>
  );
}
