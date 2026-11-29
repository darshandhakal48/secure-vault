import { FileQuestion } from 'lucide-react';
import { Link } from 'react-router-dom';

import { useAuth } from '@/app/providers';
import { APP_ROUTES, getDefaultHomeForRole } from '@/app/router/route-config';
import { EmptyState } from '@/components/feedback';
import { Button } from '@/components/ui/button';
import { useDocumentTitle } from '@/hooks';

/** Accessible 404 fallback route view without redirect loops. */
export function NotFoundPage() {
  const { isAuthenticated, user } = useAuth();
  useDocumentTitle('Page Not Found');

  const returnPath = isAuthenticated && user ? getDefaultHomeForRole(user.role) : APP_ROUTES.home;
  const returnLabel = isAuthenticated && user ? 'Return to Workspace' : 'Return to Overview';

  return (
    <div className="mx-auto flex min-h-[70vh] max-w-xl items-center justify-center px-4 py-12">
      <EmptyState
        icon={<FileQuestion className="size-5 text-muted-foreground" aria-hidden="true" />}
        title="Page not found"
        description="The requested route does not exist or may have moved."
        action={
          <Button asChild>
            <Link to={returnPath}>{returnLabel}</Link>
          </Button>
        }
      />
    </div>
  );
}

export default NotFoundPage;
