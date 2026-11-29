import type { LucideIcon } from 'lucide-react';
import {
  Dices,
  History,
  KeyRound,
  LayoutDashboard,
  Settings,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Users,
} from 'lucide-react';

import type { UserRole } from '@/lib/api';

export const APP_ROUTES = {
  home: '/',
  security: '/security',
  login: '/login',
  register: '/register',
  appOverview: '/app',
  appVault: '/app/vault',
  appVaultNew: '/app/vault/new',
  appVaultDetail: '/app/vault/:id',
  appGenerator: '/app/generator',
  appSecurity: '/app/security',
  appActivity: '/app/activity',
  appSettings: '/app/settings',
  appProfile: '/app/profile',
  adminOverview: '/admin',
  adminUsers: '/admin/users',
  adminSecurityEvents: '/admin/security-events',
} as const;

export type RouteAccessScope = 'public' | 'guest-only' | 'protected';

export interface RouteMetadata {
  readonly path: string;
  readonly title: string;
  readonly description: string;
  readonly access: RouteAccessScope;
  readonly allowedRoles?: readonly UserRole[] | undefined;
  readonly navLabel?: string | undefined;
  readonly icon?: LucideIcon | undefined;
  readonly showInSidebar?: boolean | undefined;
  readonly parentPath?: string | undefined;
  readonly parentLabel?: string | undefined;
}

/** Centralized route metadata driving titles, breadcrumbs, guards, and sidebar navigation. */
export const ROUTE_REGISTRY: readonly RouteMetadata[] = [
  {
    path: APP_ROUTES.home,
    title: 'Zero-Knowledge Password Manager',
    description: 'Local-first browser encryption powered by Argon2id and AES-256-GCM.',
    access: 'public',
  },
  {
    path: APP_ROUTES.security,
    title: 'Security Architecture',
    description:
      'Cryptographic trust boundaries, dual-password isolation, and threat model summary.',
    access: 'public',
  },
  {
    path: APP_ROUTES.login,
    title: 'Sign In',
    description: 'Sign in using your Account Email and Account Password.',
    access: 'guest-only',
  },
  {
    path: APP_ROUTES.register,
    title: 'Create Account',
    description: 'Register a Regular User Account for SecureVault.',
    access: 'guest-only',
  },
  {
    path: APP_ROUTES.appOverview,
    title: 'Overview',
    description: 'Personal Workspace readiness, Vault State summary, and quick navigation.',
    access: 'protected',
    allowedRoles: ['user'],
    navLabel: 'Overview',
    icon: LayoutDashboard,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.appVault,
    title: 'Vault',
    description: 'Client-encrypted Vault Items decrypted exclusively inside browser memory.',
    access: 'protected',
    allowedRoles: ['user'],
    navLabel: 'Vault',
    icon: KeyRound,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.appVaultNew,
    title: 'New Credential',
    description: 'Create and encrypt a new Credential locally before server persistence.',
    access: 'protected',
    allowedRoles: ['user'],
    parentPath: APP_ROUTES.appVault,
    parentLabel: 'Vault',
  },
  {
    path: APP_ROUTES.appVaultDetail,
    title: 'Credential Details',
    description: 'Inspect, update, or remove a single encrypted Credential.',
    access: 'protected',
    allowedRoles: ['user'],
    parentPath: APP_ROUTES.appVault,
    parentLabel: 'Vault',
  },
  {
    path: APP_ROUTES.appGenerator,
    title: 'Password Generator',
    description: 'Generate unbiased passwords locally using browser CSPRNG and zxcvbn scoring.',
    access: 'protected',
    allowedRoles: ['user'],
    navLabel: 'Password Generator',
    icon: Dices,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.appSecurity,
    title: 'Security Health',
    description: 'In-browser weak, short, and reused password hygiene diagnostics.',
    access: 'protected',
    allowedRoles: ['user'],
    navLabel: 'Security',
    icon: ShieldCheck,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.appActivity,
    title: 'Activity History',
    description: 'Chronological personal Audit Events across server-verified and client telemetry.',
    access: 'protected',
    allowedRoles: ['user'],
    navLabel: 'Activity History',
    icon: History,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.appSettings,
    title: 'Settings',
    description:
      'Auto-lock preferences, Account Password update, and Vault Master Password rotation.',
    access: 'protected',
    allowedRoles: ['user'],
    navLabel: 'Settings',
    icon: Settings,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.appProfile,
    title: 'Account Profile',
    description: 'Verified Account metadata, Vault status summary, and active Session controls.',
    access: 'protected',
    allowedRoles: ['user'],
    navLabel: 'Account Profile',
    icon: UserCheck,
    parentPath: APP_ROUTES.appOverview,
    parentLabel: 'Overview',
  },
  {
    path: APP_ROUTES.adminOverview,
    title: 'Admin Overview',
    description: 'Administrator operational boundary and system telemetry placeholder.',
    access: 'protected',
    allowedRoles: ['admin'],
    navLabel: 'Overview',
    icon: LayoutDashboard,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.adminUsers,
    title: 'User Accounts',
    description: 'Administrator Account activation status governance without Vault access.',
    access: 'protected',
    allowedRoles: ['admin'],
    navLabel: 'Users',
    icon: Users,
    showInSidebar: true,
  },
  {
    path: APP_ROUTES.adminSecurityEvents,
    title: 'Security Events',
    description: 'Server-verified authentication and administrative Audit Events.',
    access: 'protected',
    allowedRoles: ['admin'],
    navLabel: 'Security Events',
    icon: ShieldAlert,
    showInSidebar: true,
  },
];

function matchesRoutePattern(pattern: string, pathname: string): boolean {
  if (pattern === pathname) {
    return true;
  }
  if (!pattern.includes('/:')) {
    return false;
  }
  const patternParts = pattern.split('/');
  const pathParts = pathname.split('/');
  if (patternParts.length !== pathParts.length) {
    return false;
  }
  return patternParts.every((part, index) => {
    const candidate = pathParts[index];
    if (part.startsWith(':')) {
      return Boolean(candidate && candidate.length > 0);
    }
    return part === candidate;
  });
}

export function resolveRouteMetadata(pathname: string): RouteMetadata | undefined {
  return ROUTE_REGISTRY.find((entry) => matchesRoutePattern(entry.path, pathname));
}

export interface SidebarNavItem {
  readonly path: string;
  readonly label: string;
  readonly icon: LucideIcon;
}

export function getSidebarItemsForRole(role: UserRole): readonly SidebarNavItem[] {
  return ROUTE_REGISTRY.filter(
    (entry): entry is RouteMetadata & { navLabel: string; icon: LucideIcon } =>
      Boolean(
        entry.showInSidebar && entry.navLabel && entry.icon && entry.allowedRoles?.includes(role),
      ),
  ).map((entry) => ({
    path: entry.path,
    label: entry.navLabel,
    icon: entry.icon,
  }));
}

export function getDefaultHomeForRole(role: UserRole): string {
  return role === 'admin' ? APP_ROUTES.adminOverview : APP_ROUTES.appOverview;
}
