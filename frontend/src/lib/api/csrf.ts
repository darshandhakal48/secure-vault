import { CSRF_COOKIE_NAME } from './config';

let memoryCsrfToken: string | null = null;
let inflightCsrfPromise: Promise<string> | null = null;

/**
 * Read the non-HttpOnly `sv_csrf` cookie directly from `document.cookie` when present.
 * Note: authentication session cookie (`sv_session`) is strictly `HttpOnly` and invisible to JS.
 */
export function readCsrfCookie(cookieHeader?: string): string | null {
  const source = cookieHeader ?? (typeof document !== 'undefined' ? document.cookie : '');
  if (!source) {
    return null;
  }

  for (const part of source.split(';')) {
    const trimmed = part.trim();
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const name = trimmed.slice(0, eqIndex).trim();
    if (name === CSRF_COOKIE_NAME) {
      const value = trimmed.slice(eqIndex + 1).trim();
      if (!value) {
        return null;
      }
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }

  return null;
}

export function getCachedCsrfToken(): string | null {
  return readCsrfCookie() ?? memoryCsrfToken;
}

export function setCachedCsrfToken(token: string | null): void {
  memoryCsrfToken = token;
}

export function clearCsrfCache(): void {
  memoryCsrfToken = null;
}

/**
 * Coalesce concurrent CSRF handshake calls into one request (`GET /api/v1/auth/csrf`)
 * while storing the token strictly in JS memory/cookie (never localStorage/sessionStorage).
 */
export async function resolveCsrfToken(
  fetcher: () => Promise<string>,
  forceRefresh = false,
): Promise<string> {
  if (!forceRefresh) {
    const existing = getCachedCsrfToken();
    if (existing) {
      return existing;
    }
  } else {
    clearCsrfCache();
  }

  if (!inflightCsrfPromise) {
    inflightCsrfPromise = fetcher()
      .then((token) => {
        memoryCsrfToken = token;
        return token;
      })
      .finally(() => {
        inflightCsrfPromise = null;
      });
  }

  return inflightCsrfPromise;
}
