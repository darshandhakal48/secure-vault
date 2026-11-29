import { PanelLeftClose, PanelLeftOpen } from 'lucide-react';
import { NavLink } from 'react-router-dom';

import type { SidebarNavItem } from '@/app/router/route-config';
import { IconButton } from '@/components/ui/icon-button';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';

import { BrandMark } from './BrandMark';

export interface SidebarNavListProps {
  readonly items: readonly SidebarNavItem[];
  readonly collapsed?: boolean | undefined;
  readonly onNavigate?: (() => void) | undefined;
}

export function SidebarNavList({ items, collapsed = false, onNavigate }: SidebarNavListProps) {
  return (
    <nav aria-label="Workspace navigation" className="flex flex-col gap-1 px-2.5 py-3">
      {items.map((item) => {
        const Icon = item.icon;
        const link = (
          <NavLink
            key={item.path}
            to={item.path}
            end={item.path === '/app' || item.path === '/admin'}
            onClick={onNavigate}
            aria-label={collapsed ? item.label : undefined}
            className={({ isActive }) =>
              cn(
                'flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors duration-150 outline-none focus-visible:ring-2 focus-visible:ring-ring/80',
                collapsed && 'justify-center px-2',
                isActive
                  ? 'bg-sidebar-accent text-sidebar-accent-foreground shadow-xs'
                  : 'text-muted-foreground hover:bg-muted/60 hover:text-sidebar-foreground',
              )
            }
          >
            <Icon className="size-4 shrink-0" aria-hidden="true" />
            {!collapsed ? <span className="truncate">{item.label}</span> : null}
          </NavLink>
        );

        if (collapsed) {
          return (
            <Tooltip key={item.path}>
              <TooltipTrigger asChild>{link}</TooltipTrigger>
              <TooltipContent side="right">{item.label}</TooltipContent>
            </Tooltip>
          );
        }

        return link;
      })}
    </nav>
  );
}

export interface DesktopSidebarProps {
  readonly items: readonly SidebarNavItem[];
  readonly homePath: string;
  readonly collapsed: boolean;
  readonly onToggleCollapse: () => void;
}

export function DesktopSidebar({
  items,
  homePath,
  collapsed,
  onToggleCollapse,
}: DesktopSidebarProps) {
  return (
    <aside
      data-slot="desktop-sidebar"
      className={cn(
        'hidden shrink-0 flex-col border-r border-sidebar-border bg-sidebar transition-[width] duration-150 md:flex',
        collapsed ? 'w-[var(--sidebar-collapsed-width)]' : 'w-[var(--sidebar-width)]',
      )}
    >
      <div
        className={cn(
          'flex h-[var(--header-height)] items-center border-b border-sidebar-border px-3',
          collapsed ? 'justify-center' : 'justify-between',
        )}
      >
        <BrandMark compact={collapsed} to={homePath} />
        {!collapsed ? (
          <IconButton
            label="Collapse sidebar"
            variant="ghost"
            onClick={onToggleCollapse}
            className="size-8"
          >
            <PanelLeftClose className="size-4" aria-hidden="true" />
          </IconButton>
        ) : null}
      </div>

      <div className="flex-1 overflow-y-auto">
        <SidebarNavList items={items} collapsed={collapsed} />
      </div>

      {collapsed ? (
        <div className="flex justify-center border-t border-sidebar-border p-2.5">
          <IconButton
            label="Expand sidebar"
            variant="ghost"
            onClick={onToggleCollapse}
            className="size-8"
          >
            <PanelLeftOpen className="size-4" aria-hidden="true" />
          </IconButton>
        </div>
      ) : (
        <div className="border-t border-sidebar-border px-4 py-3 text-[11px] text-muted-foreground">
          Client-Side Zero-Knowledge Shell
        </div>
      )}
    </aside>
  );
}
