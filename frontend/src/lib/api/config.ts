export const API_V1_PREFIX = '/api/v1';
export const ROOT_HEALTH_PATH = '/health';

export const CSRF_COOKIE_NAME = 'sv_csrf';
export const CSRF_HEADER_NAME = 'X-CSRF-Token';
export const REQUEST_ID_HEADER = 'X-Request-Id';

export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

/** Assert request target is strictly same-origin relative to prevent credential/CSRF leakage. */
export function buildSameOriginApiUrl(path: string, useRootPath = false): string {
  const trimmed = path.trim();
  if (
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(trimmed)
  ) {
    throw new TypeError('API request paths must be strictly same-origin relative paths');
  }

  if (useRootPath) {
    return trimmed;
  }

  return trimmed.startsWith(API_V1_PREFIX) ? trimmed : `${API_V1_PREFIX}${trimmed}`;
}

/** Generate a canonical 36-char lowercase UUIDv4 correlation ID matching backend middleware rules. */
export function createClientRequestId(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID().toLowerCase();
  }

  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  // Set RFC 4122 version 4 and variant 1 bits safely.
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
