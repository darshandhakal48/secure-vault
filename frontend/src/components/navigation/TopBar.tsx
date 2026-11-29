import type { ReactNode } from 'react';
import { ChevronDown, ChevronRight, Lock, LogOut, Menu, Shield, Unlock, User } from 'lucide-react';
import { Link } from 'react-router-dom';

import { useAuth, useVaultState, type VaultOperationalState } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { Avatar, AvatarFallback } from '@/components/ui/avatar';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { IconButton } from '@/components/ui/icon-button';

export interface TopBarProps {
  readonly title: string;
  readonly parentLabel?: string | undefined;
  readonly parentPath?: string | undefined;
  readonly actions?: ReactNode | undefined;
  readonly onOpenMobileNav: () => void;
  readonly onLockVault?: (() => void) | undefined;
  readonly onSignOut: () => Promise<void>;
}

function getVaultBadgeProps(vaultState: VaultOperationalState) {
  switch (vaultState) {
    case 'unlocked':
      return {
        variant: 'success' as const,
        icon: Unlock,
        label: 'Vault Unlocked',
      };
    case 'uninitialized':
      return {
        variant: 'warning' as const,
        icon: Lock,
        label: 'Vault Uninitialized',
      };
    default:
      return {
        variant: 'neutral' as const,
        icon: Lock,
        label: 'Vault Locked',
      };
  }
}

export function TopBar({
  title,
  parentLabel,
  parentPath,
  actions,
  onOpenMobileNav,
  onLockVault,
  onSignOut,
}: TopBarProps) {
  const { user } = useAuth();
  const { isApplicable, vaultState } = useVaultState();

  const initials = user?.email ? user.email.slice(0, 2).toUpperCase() : 'SV';
  const vaultBadge = getVaultBadgeProps(vaultState);
  const VaultBadgeIcon = vaultBadge.icon;

  return (
    <header
      data-slot="top-bar"
      className="sticky top-0 z-30 flex h-[var(--header-height)] items-center justify-between gap-3 border-b border-border bg-surface/90 px-4 backdrop-blur-sm sm:px-6"
    >
      <div className="flex min-w-0 items-center gap-3">
        <IconButton
          label="Open navigation menu"
          variant="ghost"
          onClick={onOpenMobileNav}
          className="md:hidden"
        >
          <Menu className="size-5" aria-hidden="true" />
        </IconButton>

        <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-sm">
          {parentLabel && parentPath ? (
            <>
              <Link
                to={parentPath}
                className="truncate text-muted-foreground transition-colors hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:outline-none"
              >
                {parentLabel}
              </Link>
              <ChevronRight
                className="size-3.5 shrink-0 text-muted-foreground"
                aria-hidden="true"
              />
            </>
          ) : null}
          <span className="truncate font-semibold text-foreground">{title}</span>
        </nav>
      </div>

      <div className="flex shrink-0 items-center gap-2.5">
        {actions}

        {isApplicable ? (
          <div className="flex items-center gap-2">
            <Badge variant={vaultBadge.variant} className="hidden sm:inline-flex">
              <VaultBadgeIcon className="size-3" aria-hidden="true" />
              {vaultBadge.label}
            </Badge>
            {vaultState === 'unlocked' && onLockVault ? (
              <Button variant="outline" size="sm" onClick={onLockVault} aria-label="Lock Vault">
                <Lock className="size-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Lock Vault</span>
              </Button>
            ) : null}
          </div>
        ) : user?.role === 'admin' ? (
          <Badge variant="info" className="hidden sm:inline-flex">
            <Shield className="size-3" aria-hidden="true" />
            Administrator
          </Badge>
        ) : null}

        {user ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                aria-label="Open account menu"
                className="inline-flex items-center gap-2 rounded-lg border border-border bg-card px-2.5 py-1.5 text-left text-sm transition-colors hover:bg-muted/60 focus-visible:ring-2 focus-visible:ring-ring/80 focus-visible:outline-none"
              >
                <Avatar className="size-6">
                  <AvatarFallback>{initials}</AvatarFallback>
                </Avatar>
                <span className="hidden max-w-36 truncate text-xs font-medium text-foreground sm:inline">
                  {user.email}
                </span>
                <ChevronDown className="size-3.5 text-muted-foreground" aria-hidden="true" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              <DropdownMenuLabel className="space-y-0.5">
                <p className="truncate text-xs font-semibold text-foreground">{user.email}</p>
                <p className="text-[11px] text-muted-foreground capitalize">
                  Role: {user.role === 'admin' ? 'Administrator' : 'Regular User'}
                </p>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuGroup>
                {user.role === 'user' ? (
                  <>
                    <DropdownMenuItem asChild>
                      <Link to={APP_ROUTES.appProfile}>
                        <User className="size-4" aria-hidden="true" />
                        Account Profile
                      </Link>
                    </DropdownMenuItem>
                    <DropdownMenuItem asChild>
                      <Link to={APP_ROUTES.appSettings}>
                        <Lock className="size-4" aria-hidden="true" />
                        Settings
                      </Link>
                    </DropdownMenuItem>
                  </>
                ) : (
                  <DropdownMenuItem asChild>
                    <Link to={APP_ROUTES.adminOverview}>
                      <Shield className="size-4" aria-hidden="true" />
                      Admin Overview
                    </Link>
                  </DropdownMenuItem>
                )}
              </DropdownMenuGroup>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                variant="destructive"
                onSelect={() => {
                  void onSignOut();
                }}
              >
                <LogOut className="size-4" aria-hidden="true" />
                Sign out
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : null}
      </div>
    </header>
  );
}
