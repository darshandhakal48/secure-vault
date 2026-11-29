import { useEffect } from 'react';

const APP_BRAND = 'SecureVault';

/** Synchronize `document.title` with centralized route metadata cleanly. */
export function useDocumentTitle(title: string): void {
  useEffect(() => {
    const formatted = title ? `${title} — ${APP_BRAND}` : APP_BRAND;
    document.title = formatted;
  }, [title]);
}
