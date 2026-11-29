import { useState, type ReactNode } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';

import { useAuth, useVaultSession } from '@/app/providers';
import {
  APP_ROUTES,
  getDefaultHomeForRole,
  getSidebarItemsForRole,
  resolveRouteMetadata,
} from '@/app/router/route-config';
import { notify } from '@/components/feedback';
import { BrandMark, DesktopSidebar, SidebarNavList, TopBar } from '@/components/navigation';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { useDocumentTitle } from '@/hooks';

export interface AppShellProps {
  readonly pageActions?: ReactNode | undefined;
}

/** Primary responsive authenticated layout providing role-scoped navigation, TopBar, and skip link. */
export function AppShell({ pageActions }: AppShellProps) {
  const { user, logout } = useAuth();
  const { lockVault } = useVaultSession();
  const location = useLocation();
  const navigate = useNavigate();
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const meta = resolveRouteMetadata(location.pathname);
  const title = meta?.title ?? 'Workspace';
  const description = meta?.description;
  const role = user?.role ?? 'user';
  const sidebarItems = getSidebarItemsForRole(role);
  const homePath = getDefaultHomeForRole(role);

  useDocumentTitle(title);

  const handleLockVault = (): void => {
    lockVault('manual');
    notify.info('Vault locked', {
      description: 'Derived encryption key and decrypted credentials cleared from memory.',
    });
  };

  const handleSignOut = async (): Promise<void> => {
    lockVault();
    await logout();
    notify.info('Signed out', {
      description: 'Your session has been revoked and browser state cleared.',
    });
    void navigate(APP_ROUTES.login, { replace: true });
  };

  return (
    <div className="flex min-h-screen w-full bg-background text-foreground">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground"
      >
        Skip to main content
      </a>

      <DesktopSidebar
        items={sidebarItems}
        homePath={homePath}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
      />

      <Dialog open={mobileNavOpen} onOpenChange={setMobileNavOpen}>
        <DialogContent className="top-0 left-0 h-dvh max-h-dvh w-72 max-w-[85vw] translate-x-0 translate-y-0 rounded-none border-y-0 border-l-0 p-0">
          <DialogHeader className="border-b border-border px-4 py-4">
            <DialogTitle className="sr-only">Workspace navigation menu</DialogTitle>
            <DialogDescription className="sr-only">
              Select a SecureVault section to navigate.
            </DialogDescription>
            <BrandMark to={homePath} />
          </DialogHeader>
          <SidebarNavList items={sidebarItems} onNavigate={() => setMobileNavOpen(false)} />
        </DialogContent>
      </Dialog>

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          title={title}
          parentLabel={meta?.parentLabel}
          parentPath={meta?.parentPath}
          actions={pageActions}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onLockVault={handleLockVault}
          onSignOut={handleSignOut}
        />

        <main
          id="main-content"
          className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 lg:py-8"
        >
          <header className="mb-6 flex flex-col gap-1 border-b border-border/60 pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-foreground">{title}</h1>
              {description ? (
                <p className="mt-1 text-sm text-muted-foreground">{description}</p>
              ) : null}
            </div>
          </header>

          <Outlet />
        </main>
      </div>
    </div>
  );
}
