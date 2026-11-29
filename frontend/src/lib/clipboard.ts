import type { ClipboardClearSeconds } from './preferences';

export interface ClipboardCopyResult {
  readonly copied: boolean;
  readonly scheduledAutoClear: boolean;
  readonly reason?: 'unavailable' | 'permission_denied';
}

let activeClearTimerId: ReturnType<typeof setTimeout> | null = null;

/** Cancel any pending best-effort clipboard cleanup timer cleanly (e.g., on vault lock). */
export function clearPendingClipboardTimers(): void {
  if (activeClearTimerId !== null) {
    globalThis.clearTimeout(activeClearTimerId);
    activeClearTimerId = null;
  }
}

async function canVerifyClipboardContentsWithoutPrompt(): Promise<boolean> {
  if (typeof globalThis.navigator?.permissions?.query !== 'function') {
    return false;
  }
  try {
    const status = await globalThis.navigator.permissions.query({
      name: 'clipboard-read' as PermissionName,
    });
    return status.state === 'granted';
  } catch {
    return false;
  }
}

/**
 * Copy a field value via the browser Clipboard API without logging secrets.
 * Schedules best-effort clearing ONLY when `clipboard-read` permission is already granted
 * and the clipboard still holds the exact copied value, preventing accidental overwrite of newer user data.
 */
export async function copyWithOptionalAutoClear(
  text: string,
  clearAfterSeconds: ClipboardClearSeconds,
): Promise<ClipboardCopyResult> {
  clearPendingClipboardTimers();

  const clipboard = globalThis.navigator?.clipboard;
  if (!clipboard || typeof clipboard.writeText !== 'function') {
    return { copied: false, scheduledAutoClear: false, reason: 'unavailable' };
  }

  try {
    await clipboard.writeText(text);
  } catch {
    return { copied: false, scheduledAutoClear: false, reason: 'permission_denied' };
  }

  if (clearAfterSeconds <= 0) {
    return { copied: true, scheduledAutoClear: false };
  }

  const canSafelyCompare = await canVerifyClipboardContentsWithoutPrompt();
  if (!canSafelyCompare || typeof clipboard.readText !== 'function') {
    return { copied: true, scheduledAutoClear: false };
  }

  activeClearTimerId = globalThis.setTimeout(() => {
    activeClearTimerId = null;
    void (async () => {
      try {
        const current = await clipboard.readText();
        if (current === text) {
          await clipboard.writeText('');
        }
      } catch {
        // Best-effort only: ignore focus/permission errors when clearing.
      }
    })();
  }, clearAfterSeconds * 1000);

  return { copied: true, scheduledAutoClear: true };
}
