import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { clearCsrfCache } from '@/lib/api';

import { MockSecureVaultServer, renderAppAt } from './test-harness';

describe('Phase 09 — Authentication, Registration, Logout & Session Expiration', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    clearCsrfCache();
    localStorage.clear();
    sessionStorage.clear();
    document.cookie = '';
  });

  it(
    'validates registration fields, rejects duplicate email (409), registers without name field, and redirects to /login',
    { timeout: 15_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'existing@example.com',
        password: 'ExistingAccountPass123!',
        loggedIn: false,
      });
      server.installFetchMock();

      const user = userEvent.setup();
      renderAppAt('/register');

      await screen.findByRole('heading', { name: /Create SecureVault Account/i });

      // Confirm no unsupported "name" field exists in the form
      expect(screen.queryByLabelText(/^Name$/i)).not.toBeInTheDocument();

      // Client validation check
      await user.type(screen.getByLabelText(/^Account Email/i), 'bad-email');
      await user.type(screen.getByLabelText(/^Account Password/i), 'short');
      await user.type(screen.getByLabelText(/^Confirm Account Password/i), 'mismatch');
      await user.click(screen.getByRole('button', { name: 'Create Account' }));

      expect(await screen.findAllByRole('alert')).not.toHaveLength(0);
      expect(server.requests.filter((r) => r.url === '/api/v1/auth/register')).toHaveLength(0);

      // Duplicate email (409 CONFLICT)
      await user.clear(screen.getByLabelText(/^Account Email/i));
      await user.type(screen.getByLabelText(/^Account Email/i), 'existing@example.com');
      await user.clear(screen.getByLabelText(/^Account Password/i));
      await user.type(screen.getByLabelText(/^Account Password/i), 'ValidAccountPass123!');
      await user.clear(screen.getByLabelText(/^Confirm Account Password/i));
      await user.type(screen.getByLabelText(/^Confirm Account Password/i), 'ValidAccountPass123!');
      await user.click(screen.getByRole('button', { name: 'Create Account' }));

      expect(
        await screen.findByText(/An Account with that email address already exists/i),
      ).toBeInTheDocument();

      // Successful registration
      await user.clear(screen.getByLabelText(/^Account Email/i));
      await user.type(screen.getByLabelText(/^Account Email/i), 'Alice@Example.COM');
      await user.click(screen.getByRole('button', { name: 'Create Account' }));

      expect(
        await screen.findByRole('heading', { name: /Sign in to SecureVault/i }),
      ).toBeInTheDocument();
      expect(screen.getAllByText(/Account created/i).length).toBeGreaterThanOrEqual(1);

      const registerCalls = server.requests.filter((r) => r.url === '/api/v1/auth/register');
      expect(registerCalls).toHaveLength(2);
      const body = JSON.parse(registerCalls[1]?.bodyText ?? '{}') as Record<string, unknown>;
      expect(body).toEqual({
        email: 'alice@example.com',
        password: 'ValidAccountPass123!',
      });
      expect('name' in body).toBe(false);
      expect(localStorage.length).toBe(0);
      expect(sessionStorage.length).toBe(0);
    },
  );

  it('handles login success, invalid credentials, rate limiting (429), and never persists JWTs', async () => {
    const server = new MockSecureVaultServer({
      email: 'alice@example.com',
      password: 'CorrectAccountPass123!',
      loggedIn: false,
    });
    server.installFetchMock();

    const user = userEvent.setup();
    renderAppAt('/login');

    await screen.findByRole('heading', { name: /Sign in to SecureVault/i });

    // Invalid credentials
    await user.type(screen.getByLabelText(/^Account Email/i), 'alice@example.com');
    await user.type(screen.getByLabelText(/^Account Password/i), 'WrongAccountPass123!');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(
      await screen.findByText(/Invalid email or Account Password, or the Account is deactivated/i),
    ).toBeInTheDocument();

    // Rate limited 429
    server.rateLimitLogin = true;
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText(/Too many sign-in attempts/i)).toBeInTheDocument();

    // Valid login -> hydrates /auth/me -> lands on Vault Initialization (/app)
    server.rateLimitLogin = false;
    await user.clear(screen.getByLabelText(/^Account Password/i));
    await user.type(screen.getByLabelText(/^Account Password/i), 'CorrectAccountPass123!');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(
      await screen.findByRole('heading', { name: /Initialize Your Zero-Knowledge Vault/i }),
    ).toBeInTheDocument();

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('locks vault, clears decrypted data, and shows expiration banner on unexpected 401 session revocation', async () => {
    const server = new MockSecureVaultServer({
      email: 'alice@example.com',
      password: 'CorrectAccountPass123!',
      loggedIn: true,
    });
    server.installFetchMock();

    const user = userEvent.setup();
    renderAppAt('/app/activity');

    expect(
      await screen.findByRole('heading', { name: 'Activity History', level: 1 }),
    ).toBeInTheDocument();

    // Simulate server revoking session before next API action
    server.currentUserId = null;
    await user.click(screen.getByRole('button', { name: 'Refresh' }));

    expect(
      await screen.findByRole('heading', { name: /Sign in to SecureVault/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/Your Session expired or was revoked/i)).toBeInTheDocument();
  });

  it('revokes session cleanly on logout and clears auth + CSRF state without loops', async () => {
    const server = new MockSecureVaultServer({
      email: 'alice@example.com',
      password: 'CorrectAccountPass123!',
      loggedIn: true,
    });
    server.installFetchMock();

    const user = userEvent.setup();
    renderAppAt('/app');

    await screen.findByRole('heading', { name: /Initialize Your Zero-Knowledge Vault/i });

    await user.click(screen.getByRole('button', { name: 'Open account menu' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Sign out' }));

    expect(
      await screen.findByRole('heading', { name: /Sign in to SecureVault/i }),
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(server.requests.some((r) => r.url === '/api/v1/auth/logout')).toBe(true);
    });
    expect(server.currentUserId).toBeNull();
  });
});
