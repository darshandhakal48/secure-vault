import { ArrowLeft } from 'lucide-react';
import { Link, Outlet } from 'react-router-dom';

import { APP_ROUTES } from '@/app/router/route-config';
import { BrandMark } from '@/components/navigation';

/** Centered, distraction-free public authentication shell for `/login` and `/register`. */
export function PublicAuthLayout() {
  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground">
      <header className="border-b border-border/70 bg-surface/80">
        <div className="mx-auto flex h-16 max-w-5xl items-center justify-between px-4 sm:px-6">
          <BrandMark to={APP_ROUTES.home} />
          <Link
            to={APP_ROUTES.home}
            className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:outline-none"
          >
            <ArrowLeft className="size-3.5" aria-hidden="true" />
            Back to overview
          </Link>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center px-4 py-12">
        <Outlet />
      </main>

      <footer className="border-t border-border/60 py-5 text-center text-xs text-muted-foreground">
        SecureVault v1 does not provide Account Password or Master Password recovery.
      </footer>
    </div>
  );
}
