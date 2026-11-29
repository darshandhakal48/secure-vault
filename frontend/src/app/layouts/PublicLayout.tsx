import { Link, NavLink, Outlet } from 'react-router-dom';

import { useAuth } from '@/app/providers';
import { APP_ROUTES, getDefaultHomeForRole } from '@/app/router/route-config';
import { BrandMark } from '@/components/navigation';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

/** Public marketing and cryptographic documentation layout preserving clean navigation and contrast. */
export function PublicLayout() {
  const { isAuthenticated, user } = useAuth();

  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground">
      <a
        href="#public-main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground"
      >
        Skip to main content
      </a>

      <header className="sticky top-0 z-30 border-b border-border/80 bg-surface/90 backdrop-blur-sm">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-6">
            <BrandMark to={APP_ROUTES.home} />
            <nav aria-label="Public navigation" className="hidden items-center gap-1 sm:flex">
              <NavLink
                to={APP_ROUTES.home}
                end
                className={({ isActive }) =>
                  cn(
                    'rounded-md px-3 py-1.5 text-sm font-medium transition-colors',
                    isActive
                      ? 'bg-muted text-foreground'
                      : 'text-muted-foreground hover:text-foreground',
                  )
                }
              >
                Overview
              </NavLink>
              <NavLink
                to={APP_ROUTES.security}
                className={({ isActive }) =>
                  cn(
                    'rounded-md px-3 py-1.5 text-sm font-medium transition-colors',
                    isActive
                      ? 'bg-muted text-foreground'
                      : 'text-muted-foreground hover:text-foreground',
                  )
                }
              >
                Security Architecture
              </NavLink>
            </nav>
          </div>

          <div className="flex items-center gap-2">
            {isAuthenticated && user ? (
              <Button asChild size="sm">
                <Link to={getDefaultHomeForRole(user.role)}>Open Workspace</Link>
              </Button>
            ) : (
              <>
                <Button asChild variant="ghost" size="sm">
                  <Link to={APP_ROUTES.login}>Sign in</Link>
                </Button>
                <Button asChild size="sm">
                  <Link to={APP_ROUTES.register}>Create account</Link>
                </Button>
              </>
            )}
          </div>
        </div>
      </header>

      <main
        id="public-main-content"
        className="mx-auto w-full max-w-6xl flex-1 px-4 py-10 sm:px-6 lg:py-14"
      >
        <Outlet />
      </main>

      <footer className="border-t border-border/70 py-6">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>SecureVault — CYB225 Assessment 4</span>
          <div className="flex items-center gap-4">
            <Link to={APP_ROUTES.security} className="hover:text-foreground">
              Security &amp; Limitations
            </Link>
            <span>Browser-Only AES-256-GCM &amp; Argon2id</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
