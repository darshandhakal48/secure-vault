import { ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';

import { APP_ROUTES } from '@/app/router/route-config';
import { cn } from '@/lib/utils';

export interface BrandMarkProps {
  readonly compact?: boolean | undefined;
  readonly to?: string | undefined;
  readonly className?: string | undefined;
}

/** Consistent minimal SecureVault brand identity link. */
export function BrandMark({ compact = false, to = APP_ROUTES.home, className }: BrandMarkProps) {
  return (
    <Link
      to={to}
      className={cn(
        'inline-flex items-center gap-2.5 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:ring-offset-2 focus-visible:ring-offset-background',
        className,
      )}
    >
      <div className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-primary/35 bg-primary/15 text-primary">
        <ShieldCheck className="size-4.5" aria-hidden="true" />
      </div>
      {!compact ? (
        <span className="flex flex-col leading-tight">
          <span className="text-sm font-semibold tracking-tight text-foreground">SecureVault</span>
          <span className="text-[11px] text-muted-foreground">Zero-Knowledge Vault</span>
        </span>
      ) : null}
    </Link>
  );
}
