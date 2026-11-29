import { useEffect, useRef } from 'react';

export interface UseVaultAutoLockOptions {
  readonly enabled: boolean;
  readonly timeoutMinutes: number;
  readonly onAutoLock: () => void;
}

/**
 * Enforce configurable inactivity auto-lock (`PROJECT_SPECIFICATION.md` §3.2) without leaking
 * sensitive inputs or firing when the Vault is already locked/uninitialized.
 */
export function useVaultAutoLock({
  enabled,
  timeoutMinutes,
  onAutoLock,
}: UseVaultAutoLockOptions): void {
  const onAutoLockRef = useRef(onAutoLock);
  const lastActivityRef = useRef(0);

  useEffect(() => {
    onAutoLockRef.current = onAutoLock;
  }, [onAutoLock]);

  useEffect(() => {
    if (!enabled || timeoutMinutes <= 0 || typeof window === 'undefined') {
      return;
    }

    const timeoutMs = timeoutMinutes * 60_000;
    lastActivityRef.current = Date.now();
    let lastTouchThrottle = lastActivityRef.current;

    const recordActivity = (throttle = false): void => {
      const now = Date.now();
      if (throttle && now - lastTouchThrottle < 1000) {
        return;
      }
      lastTouchThrottle = now;
      lastActivityRef.current = now;
    };

    const handleMouseMove = (): void => recordActivity(true);
    const handleImmediateActivity = (): void => recordActivity(false);
    const handleVisibilityChange = (): void => {
      if (document.visibilityState === 'visible') {
        if (Date.now() - lastActivityRef.current >= timeoutMs) {
          onAutoLockRef.current();
        }
      }
    };

    window.addEventListener('pointerdown', handleImmediateActivity, { passive: true });
    window.addEventListener('keydown', handleImmediateActivity, { passive: true });
    window.addEventListener('scroll', handleMouseMove, { passive: true });
    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    document.addEventListener('visibilitychange', handleVisibilityChange);

    const intervalMs = Math.min(10_000, Math.max(1000, Math.floor(timeoutMs / 6)));
    const intervalId = window.setInterval(() => {
      if (Date.now() - lastActivityRef.current >= timeoutMs) {
        onAutoLockRef.current();
      }
    }, intervalMs);

    return () => {
      window.clearInterval(intervalId);
      window.removeEventListener('pointerdown', handleImmediateActivity);
      window.removeEventListener('keydown', handleImmediateActivity);
      window.removeEventListener('scroll', handleMouseMove);
      window.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [enabled, timeoutMinutes]);
}
