import { Toaster as SonnerToaster } from 'sonner';

/** Centralized dark-themed notification renderer using `sonner`. */
export function AppToaster() {
  return (
    <SonnerToaster
      position="bottom-right"
      theme="dark"
      richColors
      closeButton
      toastOptions={{
        classNames: {
          toast:
            'border border-border bg-card text-card-foreground shadow-[var(--shadow-popover)] font-sans',
          title: 'text-sm font-medium',
          description: 'text-xs text-muted-foreground',
          actionButton: 'bg-primary text-primary-foreground',
          cancelButton: 'bg-secondary text-secondary-foreground',
        },
      }}
    />
  );
}
