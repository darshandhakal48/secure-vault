export const AUTO_LOCK_OPTIONS = [1, 5, 15, 30] as const;
export type AutoLockMinutes = (typeof AUTO_LOCK_OPTIONS)[number];
export const DEFAULT_AUTO_LOCK_MINUTES: AutoLockMinutes = 5;

export const CLIPBOARD_CLEAR_OPTIONS = [0, 30, 60] as const;
export type ClipboardClearSeconds = (typeof CLIPBOARD_CLEAR_OPTIONS)[number];
export const DEFAULT_CLIPBOARD_CLEAR_SECONDS: ClipboardClearSeconds = 30;

export interface UserPreferences {
  readonly autoLockMinutes: AutoLockMinutes;
  readonly clipboardClearSeconds: ClipboardClearSeconds;
}

const PREFS_STORAGE_PREFIX = 'securevault:prefs:v1:';

export function getDefaultPreferences(): UserPreferences {
  return {
    autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES,
    clipboardClearSeconds: DEFAULT_CLIPBOARD_CLEAR_SECONDS,
  };
}

function getStorageKey(userId: string): string {
  return `${PREFS_STORAGE_PREFIX}${userId}`;
}

function isValidAutoLock(value: unknown): value is AutoLockMinutes {
  return typeof value === 'number' && (AUTO_LOCK_OPTIONS as readonly number[]).includes(value);
}

function isValidClipboardClear(value: unknown): value is ClipboardClearSeconds {
  return (
    typeof value === 'number' && (CLIPBOARD_CLEAR_OPTIONS as readonly number[]).includes(value)
  );
}

/**
 * Load strictly non-secret UI preferences (`autoLockMinutes`, `clipboardClearSeconds`)
 * scoped per `user_id` (`PROJECT_SPECIFICATION.md` §3.2). Never stores secrets or tokens.
 */
export function loadUserPreferences(userId: string | null | undefined): UserPreferences {
  const defaults = getDefaultPreferences();
  if (!userId || typeof globalThis.localStorage === 'undefined') {
    return defaults;
  }

  try {
    const raw = globalThis.localStorage.getItem(getStorageKey(userId));
    if (!raw) {
      return defaults;
    }
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      return defaults;
    }
    const obj = parsed as Record<string, unknown>;
    return {
      autoLockMinutes: isValidAutoLock(obj['autoLockMinutes'])
        ? obj['autoLockMinutes']
        : defaults.autoLockMinutes,
      clipboardClearSeconds: isValidClipboardClear(obj['clipboardClearSeconds'])
        ? obj['clipboardClearSeconds']
        : defaults.clipboardClearSeconds,
    };
  } catch {
    return defaults;
  }
}

export function saveUserPreferences(userId: string, prefs: UserPreferences): UserPreferences {
  const normalized: UserPreferences = {
    autoLockMinutes: isValidAutoLock(prefs.autoLockMinutes)
      ? prefs.autoLockMinutes
      : DEFAULT_AUTO_LOCK_MINUTES,
    clipboardClearSeconds: isValidClipboardClear(prefs.clipboardClearSeconds)
      ? prefs.clipboardClearSeconds
      : DEFAULT_CLIPBOARD_CLEAR_SECONDS,
  };

  if (typeof globalThis.localStorage !== 'undefined') {
    try {
      globalThis.localStorage.setItem(getStorageKey(userId), JSON.stringify(normalized));
    } catch {
      // Ignore storage quota/private-browsing write failures cleanly.
    }
  }

  return normalized;
}
