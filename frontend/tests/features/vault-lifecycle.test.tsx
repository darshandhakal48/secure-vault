import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { useVaultAutoLock } from '@/hooks/use-vault-auto-lock';
import { clearCsrfCache } from '@/lib/api';

import { MockSecureVaultServer, renderAppAt } from './test-harness';

function AutoLockHarness({
  enabled,
  timeoutMinutes,
  onAutoLock,
}: {
  enabled: boolean;
  timeoutMinutes: number;
  onAutoLock: () => void;
}) {
  useVaultAutoLock({ enabled, timeoutMinutes, onAutoLock });
  return <div>Auto-lock active</div>;
}

describe('Phase 09 — Master Password Lifecycle, Sentinel Verification, Key Release & Auto-Lock', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    clearCsrfCache();
    localStorage.clear();
    sessionStorage.clear();
    document.cookie = '';
  });

  it(
    'initializes Vault without transmitting Master Password, rejects wrong Master Password locally, unlocks, and locks cleanly',
    { timeout: 20_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'alice@example.com',
        password: 'CorrectAccountPass123!',
        loggedIn: true,
      });
      server.installFetchMock();

      const masterPass = 'My-Ultra-Secret-Master-Passphrase-9!';
      const user = userEvent.setup();
      const firstMount = renderAppAt('/app');

      // 1. Vault Initialization
      await screen.findByRole('heading', { name: /Initialize Your Zero-Knowledge Vault/i });

      await user.type(screen.getByLabelText(/^Master Password/i), masterPass);
      await user.type(screen.getByLabelText(/^Confirm Master Password/i), masterPass);
      await user.click(
        screen.getByRole('checkbox', {
          name: /I understand that forgetting my Master Password/i,
        }),
      );
      await user.click(screen.getByRole('button', { name: /Initialize & Unlock Vault/i }));

      expect(await screen.findByText('Vault Unlocked', {}, { timeout: 5000 })).toBeInTheDocument();
      expect(
        await screen.findByText('Your Vault is empty', {}, { timeout: 5000 }),
      ).toBeInTheDocument();

      // Verify POST /api/v1/vault transmitted NO Master Password or key
      const initReq = server.requests.find((r) => r.method === 'POST' && r.url === '/api/v1/vault');
      expect(initReq).toBeDefined();
      expect(initReq?.bodyText).not.toContain(masterPass);
      const initJson = JSON.parse(initReq?.bodyText ?? '{}') as Record<string, unknown>;
      expect(Object.keys(initJson).sort()).toEqual([
        'encrypted_sentinel',
        'encryption_algorithm',
        'kdf_algorithm',
        'kdf_params',
        'kdf_salt',
        'verification_nonce',
      ]);

      // 2. Manual lock transitions UI back to locked state and sends client_reported activity
      const lockButtons = screen.getAllByRole('button', { name: 'Lock Vault' });
      await user.click(lockButtons[0]!);
      expect(
        await screen.findByRole('heading', { name: /Unlock Your Vault/i }),
      ).toBeInTheDocument();
      expect(screen.getByText('Vault Locked')).toBeInTheDocument();

      await waitFor(() => {
        const lockEventReq = server.requests.find(
          (r) =>
            r.method === 'POST' &&
            r.url === '/api/v1/activity/events' &&
            r.bodyText?.includes('vault_locked_manual'),
        );
        expect(lockEventReq).toBeDefined();
      });

      // 3. Wrong Master Password fails locally on AES-GCM sentinel check without transmitting candidate password
      const wrongMaster = 'Wrong-Master-Passphrase-Attempt!';
      await user.type(screen.getByLabelText(/^Master Password/i), wrongMaster);
      await user.click(screen.getByRole('button', { name: /Unlock Vault/i }));

      expect(
        await screen.findByText(
          /Incorrect Master Password or corrupted verification sentinel/i,
          {},
          { timeout: 5000 },
        ),
      ).toBeInTheDocument();
      expect(server.requests.every((r) => !(r.bodyText ?? '').includes(wrongMaster))).toBe(true);

      // 4. Correct Master Password unlocks cleanly
      await user.type(screen.getByLabelText(/^Master Password/i), masterPass);
      await user.click(screen.getByRole('button', { name: /Unlock Vault/i }));
      expect(await screen.findByText('Vault Unlocked', {}, { timeout: 5000 })).toBeInTheDocument();

      // 5. Logout while unlocked locks key handle & unmounts unlocked UI cleanly
      await user.click(screen.getByRole('button', { name: 'Open account menu' }));
      await user.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
      expect(
        await screen.findByRole('heading', { name: /Sign in to SecureVault/i }),
      ).toBeInTheDocument();

      firstMount.unmount();
    },
  );

  it(
    'fails closed on unsupported key_version or corrupted vault metadata',
    { timeout: 15_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'alice@example.com',
        password: 'CorrectAccountPass123!',
        loggedIn: true,
      });
      server.vaultByUserId.set('11111111-1111-4111-8111-111111111111', {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        user_id: '11111111-1111-4111-8111-111111111111',
        kdf_algorithm: 'argon2id',
        kdf_params: { memory_kib: 65536, iterations: 3, parallelism: 1 },
        kdf_salt: btoa('1234567890123456'),
        encryption_algorithm: 'AES-256-GCM',
        encrypted_sentinel: btoa('0123456789abcdef0123456789abcdef0123456789abcdef'),
        verification_nonce: btoa('123456789012'),
        key_version: 0, // Invalid key_version
        created_at: '2026-11-29T10:00:00Z',
        updated_at: '2026-11-29T10:00:00Z',
      });
      server.installFetchMock();

      const user = userEvent.setup();
      renderAppAt('/app');

      await screen.findByRole('heading', { name: /Unlock Your Vault/i });
      await user.type(screen.getByLabelText(/^Master Password/i), 'Any-Password-Attempt-12!');
      await user.click(screen.getByRole('button', { name: /Unlock Vault/i }));

      expect(await screen.findByText(/unsupported parameters or version/i)).toBeInTheDocument();
      expect(screen.getByText('Vault Locked')).toBeInTheDocument();
    },
  );

  it('triggers inactivity auto-lock after configured minutes and resets timer on activity', () => {
    vi.useFakeTimers();
    const onAutoLock = vi.fn();

    render(<AutoLockHarness enabled timeoutMinutes={1} onAutoLock={onAutoLock} />);

    // Advance 45 seconds then simulate keypress -> resets timer
    act(() => {
      vi.advanceTimersByTime(45_000);
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'a' }));
    });
    expect(onAutoLock).not.toHaveBeenCalled();

    // Advance another 45 seconds (total 90s since mount, but 45s since activity) -> still unlocked
    act(() => {
      vi.advanceTimersByTime(45_000);
    });
    expect(onAutoLock).not.toHaveBeenCalled();

    // Advance remaining 20 seconds -> auto-lock triggers
    act(() => {
      vi.advanceTimersByTime(20_000);
    });
    expect(onAutoLock).toHaveBeenCalledTimes(1);
  });
});
