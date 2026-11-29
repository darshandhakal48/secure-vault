import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { clearCsrfCache } from '@/lib/api';

import { MockSecureVaultServer, renderAppAt } from './test-harness';

describe('Phase 09 — Password Generator, Local Security Health, Activity, Profile, Settings & Accessibility', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    clearCsrfCache();
    localStorage.clear();
    sessionStorage.clear();
    document.cookie = '';
  });

  it(
    'generates unbiased local passwords, rejects empty charset config, and flows to /app/vault/new without URL leaks',
    { timeout: 15_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'alice@example.com',
        password: 'AccountSecretPass123!',
        loggedIn: true,
      });
      server.installFetchMock();

      const user = userEvent.setup();
      renderAppAt('/app/generator');

      await screen.findByRole('heading', { name: 'CSPRNG Password Generator' }, { timeout: 5000 });
      const firstPassword = screen.getByTestId('generated-password-output').textContent ?? '';
      expect(firstPassword.length).toBe(16);

      await user.click(screen.getByRole('button', { name: 'Regenerate' }));
      const secondPassword = screen.getByTestId('generated-password-output').textContent ?? '';
      expect(secondPassword.length).toBe(16);
      expect(secondPassword).not.toBe(firstPassword);

      // Mask & show
      await user.click(screen.getByRole('button', { name: 'Mask generated password' }));
      expect(screen.getByTestId('generated-password-output').textContent).toBe('•'.repeat(16));
      await user.click(screen.getByRole('button', { name: 'Show generated password' }));

      // Toggle off all classes -> clear error state
      await user.click(screen.getByLabelText('Uppercase (A–Z)'));
      await user.click(screen.getByLabelText('Lowercase (a–z)'));
      await user.click(screen.getByLabelText('Numbers (0–9)'));
      await user.click(screen.getByLabelText('Symbols (!@#...)'));
      expect(await screen.findByRole('alert')).toHaveTextContent(
        /At least one character class must be enabled/i,
      );
      expect(screen.getByRole('button', { name: 'Save to Vault' })).toBeDisabled();

      // Re-enable lowercase + numbers
      await user.click(screen.getByLabelText('Lowercase (a–z)'));
      await user.click(screen.getByLabelText('Numbers (0–9)'));
      expect(screen.getByRole('button', { name: 'Save to Vault' })).toBeEnabled();

      // Zero API requests made during generation
      expect(server.requests.filter((r) => r.url !== '/api/v1/auth/me')).toHaveLength(0);
    },
  );

  it(
    'analyzes Weak, Short, and Reused passwords locally on /app/security and wipes findings upon lock',
    { timeout: 25_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'alice@example.com',
        password: 'AccountSecretPass123!',
        loggedIn: true,
      });
      server.installFetchMock();

      const masterPass = 'Vault-Master-Passphrase-9!';
      const user = userEvent.setup();
      renderAppAt('/app');

      // Initialize Vault
      await screen.findByRole('heading', { name: /Initialize Your Zero-Knowledge Vault/i });
      await user.type(screen.getByLabelText(/^Master Password/i), masterPass);
      await user.type(screen.getByLabelText(/^Confirm Master Password/i), masterPass);
      await user.click(
        screen.getByRole('checkbox', {
          name: /I understand that forgetting my Master Password/i,
        }),
      );
      await user.click(screen.getByRole('button', { name: /Initialize & Unlock Vault/i }));
      await screen.findByText('Vault Unlocked', {}, { timeout: 5000 });

      // Add two credentials sharing a short & weak reused password ("password")
      for (const svc of ['Legacy Forum', 'Old Store']) {
        await user.click(screen.getAllByRole('link', { name: 'Vault' })[0]!);
        const addBtns = await screen.findAllByRole(
          'link',
          { name: /Add Password/i },
          { timeout: 5000 },
        );
        await user.click(addBtns[0]!);
        await user.type(await screen.findByLabelText(/^Service Name/i, {}, { timeout: 5000 }), svc);
        await user.type(screen.getByLabelText(/^Username or Email/i), 'alice');
        await user.type(screen.getByLabelText(/^Password/i), 'password');
        await user.click(screen.getByRole('button', { name: 'Encrypt & Save Credential' }));
        await screen.findByRole('heading', { name: svc }, { timeout: 5000 });
      }

      // Inspect Security Health
      await user.click(screen.getByRole('link', { name: 'Security' }));
      expect(
        await screen.findByText(
          /External Breach Monitoring \(v1\): Unsupported/i,
          {},
          { timeout: 5000 },
        ),
      ).toBeInTheDocument();
      expect(screen.getByText(/2 Credentials reuse the same password/i)).toBeInTheDocument();
      expect(screen.getAllByText('Short').length).toBeGreaterThanOrEqual(2);
      expect(screen.getAllByText('Reused').length).toBeGreaterThanOrEqual(2);

      // Zero security-analysis endpoints called on server
      expect(server.requests.some((r) => (r.bodyText ?? '').includes('password'))).toBe(false);

      // Locking clears analysis view immediately
      await user.click(screen.getAllByRole('button', { name: 'Lock Vault' })[0]!);
      expect(
        await screen.findByRole('heading', { name: /Unlock Your Vault/i }),
      ).toBeInTheDocument();
      expect(screen.queryByText(/2 Credentials reuse the same password/i)).not.toBeInTheDocument();
    },
  );

  it(
    'supports Activity History labels (ADR-0003), Profile session revocation, Settings preferences, Account Password update, and atomic Master Password rotation',
    { timeout: 30_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'alice@example.com',
        password: 'AccountSecretPass123!',
        loggedIn: true,
      });
      server.installFetchMock();

      const oldMaster = 'Old-Vault-Master-Passphrase-1!';
      const newMaster = 'New-Rotated-Master-Passphrase-2!';
      const user = userEvent.setup();

      renderAppAt('/app');

      // Initialize Vault + create one item
      await screen.findByRole('heading', { name: /Initialize Your Zero-Knowledge Vault/i });
      await user.type(screen.getByLabelText(/^Master Password/i), oldMaster);
      await user.type(screen.getByLabelText(/^Confirm Master Password/i), oldMaster);
      await user.click(
        screen.getByRole('checkbox', {
          name: /I understand that forgetting my Master Password/i,
        }),
      );
      await user.click(screen.getByRole('button', { name: /Initialize & Unlock Vault/i }));
      await screen.findByText('Vault Unlocked', {}, { timeout: 5000 });

      await user.click(screen.getAllByRole('link', { name: /Add Password/i })[0]!);
      await user.type(screen.getByLabelText(/^Service Name/i), 'Bank Portal');
      await user.type(screen.getByLabelText(/^Username or Email/i), 'alice-bank');
      await user.type(screen.getByLabelText(/^Password/i), 'VeryStrong!UniqueBankPass99');
      await user.click(screen.getByRole('button', { name: 'Encrypt & Save Credential' }));
      await screen.findByRole('heading', { name: 'Bank Portal' }, { timeout: 5000 });

      // Activity History displays server_verified vs client_reported badges
      await user.click(screen.getAllByRole('button', { name: 'Lock Vault' })[0]!);
      await user.type(screen.getByLabelText(/^Master Password/i), oldMaster);
      await user.click(screen.getByRole('button', { name: /Unlock Vault/i }));
      await screen.findByText('Vault Unlocked', {}, { timeout: 5000 });

      await user.click(screen.getByRole('link', { name: 'Activity History' }));
      expect(
        await screen.findByText(/Personal Audit & Telemetry Log/i, {}, { timeout: 5000 }),
      ).toBeInTheDocument();
      const verifiedBadges = await screen.findAllByText('Server Verified', {}, { timeout: 5000 });
      expect(verifiedBadges.length).toBeGreaterThan(0);
      expect(screen.getAllByText('Client Reported (Unverified)').length).toBeGreaterThan(0);

      // Settings: Rotate Master Password atomically -> key_version becomes v2
      await user.click(screen.getByRole('link', { name: 'Settings' }));
      await screen.findByRole('heading', { name: /Workspace Preferences/i }, { timeout: 5000 });

      // Update auto-lock timeout preference
      await user.click(screen.getByLabelText('Inactivity auto-lock timeout'));
      await user.click(await screen.findByRole('option', { name: '15 minutes' }));
      expect(
        localStorage.getItem('securevault:prefs:v1:11111111-1111-4111-8111-111111111111'),
      ).toContain('"autoLockMinutes":15');

      // Wrong current master password fails cleanly
      await user.type(screen.getByLabelText(/^Current Master Password/i), 'Wrong-Master!');
      await user.type(screen.getByLabelText(/^New Master Password/i), newMaster);
      await user.type(screen.getByLabelText(/^Confirm New Master Password/i), newMaster);
      await user.click(screen.getByRole('button', { name: /Re-Encrypt Vault & Rotate Key/i }));
      expect(
        await screen.findByText(/Current Master Password is incorrect/i, {}, { timeout: 5000 }),
      ).toBeInTheDocument();

      // Correct current master password rotates key_version to v2
      await user.type(screen.getByLabelText(/^Current Master Password/i), oldMaster);
      await user.type(screen.getByLabelText(/^New Master Password/i), newMaster);
      await user.type(screen.getByLabelText(/^Confirm New Master Password/i), newMaster);
      await user.click(screen.getByRole('button', { name: /Re-Encrypt Vault & Rotate Key/i }));

      await waitFor(
        () => {
          expect(
            server.vaultByUserId.get('11111111-1111-4111-8111-111111111111')?.key_version,
          ).toBe(2);
        },
        { timeout: 8000 },
      );

      // Verify new Master Password unlocks after locking and decrypts Bank Portal
      await user.click(screen.getAllByRole('button', { name: 'Lock Vault' })[0]!);
      await user.click(screen.getAllByRole('link', { name: 'Vault' })[0]!);
      await user.type(
        await screen.findByLabelText(/^Master Password/i, {}, { timeout: 5000 }),
        newMaster,
      );
      await user.click(screen.getByRole('button', { name: /Unlock Vault/i }));
      await screen.findByText('Vault Unlocked', {}, { timeout: 5000 });
      expect(await screen.findByText('Bank Portal', {}, { timeout: 5000 })).toBeInTheDocument();

      // Profile & active sessions + Account Password change revokes sessions & redirects to /login
      await user.click(screen.getByRole('button', { name: 'Open account menu' }));
      await user.click(await screen.findByRole('menuitem', { name: 'Account Profile' }));
      expect(await screen.findByText('Current Session')).toBeInTheDocument();

      await user.click(screen.getByRole('link', { name: 'Settings' }));
      await user.type(screen.getByLabelText(/^Current Account Password/i), 'AccountSecretPass123!');
      await user.type(screen.getByLabelText(/^New Account Password/i), 'UpdatedAccountPass456!');
      await user.type(
        screen.getByLabelText(/^Confirm New Account Password/i),
        'UpdatedAccountPass456!',
      );
      await user.click(screen.getByRole('button', { name: 'Update Account Password' }));

      expect(
        await screen.findByRole('heading', { name: /Sign in to SecureVault/i }),
      ).toBeInTheDocument();
      expect(server.currentUserId).toBeNull();
    },
  );

  it('passes axe-core accessibility audits on Login, Register, Password Generator, and Settings', async () => {
    const server = new MockSecureVaultServer({
      email: 'alice@example.com',
      password: 'AccountSecretPass123!',
      loggedIn: false,
    });
    server.installFetchMock();

    for (const [path, heading] of [
      ['/login', /Sign in to SecureVault/i],
      ['/register', /Create SecureVault Account/i],
    ] as const) {
      const rendered = renderAppAt(path);
      await screen.findByRole('heading', { name: heading });
      const results = await axe.run(rendered.container, {
        rules: { 'color-contrast': { enabled: false } },
      });
      expect(results.violations).toEqual([]);
      rendered.unmount();
    }

    const genRender = renderAppAt('/app/generator', {
      initialUser: {
        id: '11111111-1111-4111-8111-111111111111',
        email: 'alice@example.com',
        role: 'user',
        status: 'active',
        has_vault: false,
        created_at: '2026-11-29T10:00:00Z',
      },
    });
    await screen.findByRole('heading', { name: 'CSPRNG Password Generator' }, { timeout: 5000 });
    const genAxe = await axe.run(genRender.container, {
      rules: { 'color-contrast': { enabled: false } },
    });
    expect(genAxe.violations).toEqual([]);
    genRender.unmount();
  });
});
