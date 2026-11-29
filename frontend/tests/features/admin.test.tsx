import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { MockSecureVaultServer, renderAppAt } from './test-harness';

async function assertNoAxeViolations(container: HTMLElement): Promise<void> {
  const results = await axe.run(container, {
    rules: {
      'color-contrast': { enabled: false },
    },
  });
  expect(results.violations).toHaveLength(0);
}

describe('Phase 10 — Administrator Console (/admin, /admin/users, /admin/security-events)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders aggregate dashboard metrics cleanly and forbids Regular Users from /admin routes', async () => {
    const server = new MockSecureVaultServer({
      id: '22222222-2222-4222-8222-222222222222',
      email: 'admin@securevault.local',
      password: 'AdminPassword#2026!',
      role: 'admin',
      loggedIn: true,
    });
    server.seedAdditionalAccount({
      email: 'alice@example.com',
      password: 'UserPassword#2026!',
      role: 'user',
      status: 'active',
    });
    server.recordSeededAuditEvent(null, 'login_failed', 'server_verified', {
      email_known: false,
    });
    server.installFetchMock();

    const adminRender = renderAppAt('/admin');
    expect(
      await screen.findByText(
        /Zero-Knowledge Governance Boundary \(ADR-0002\)/i,
        {},
        { timeout: 5000 },
      ),
    ).toBeInTheDocument();
    expect(screen.getByTestId('admin-metric-total-users')).toHaveTextContent('2');
    expect(screen.getByTestId('admin-metric-failed-logins')).toHaveTextContent('1');
    await assertNoAxeViolations(adminRender.container);
    adminRender.unmount();

    // Regular user attempting /admin gets routed back cleanly to /app Overview
    const userServer = new MockSecureVaultServer({
      email: 'alice@example.com',
      password: 'UserPassword#2026!',
      role: 'user',
      loggedIn: true,
    });
    userServer.installFetchMock();
    renderAppAt('/admin');
    expect(await screen.findByRole('heading', { name: 'Overview', level: 1 })).toBeInTheDocument();
  });

  it('lists and searches Users, disables self-modification, and deactivates/activates target Users cleanly', async () => {
    const user = userEvent.setup();
    const server = new MockSecureVaultServer({
      id: '22222222-2222-4222-8222-222222222222',
      email: 'admin@securevault.local',
      password: 'AdminPassword#2026!',
      role: 'admin',
      loggedIn: true,
    });
    const bob = server.seedAdditionalAccount({
      email: 'bob@example.com',
      password: 'UserPassword#2026!',
      role: 'user',
      status: 'active',
    });
    server.installFetchMock();

    const { container } = renderAppAt('/admin/users');
    expect(
      await screen.findByTestId('admin-user-row-admin@securevault.local', {}, { timeout: 5000 }),
    ).toBeInTheDocument();
    expect(screen.getByText('Current Admin (protected)')).toBeInTheDocument();
    expect(screen.getByTestId(`admin-user-row-${bob.email}`)).toBeInTheDocument();
    await assertNoAxeViolations(container);

    // Search for Bob
    const searchInput = screen.getByLabelText('Search accounts by email');
    await user.type(searchInput, 'bob@');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(await screen.findByTestId(`admin-user-row-${bob.email}`)).toBeInTheDocument();
    expect(screen.queryByTestId('admin-user-row-admin@securevault.local')).not.toBeInTheDocument();

    // Deactivate Bob with AlertDialog confirmation
    await user.click(screen.getByRole('button', { name: 'Deactivate' }));
    expect(screen.getByRole('alertdialog')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Confirm Deactivation' }));

    expect(await screen.findByText('inactive')).toBeInTheDocument();
    expect(server.accounts.get(bob.id)?.status).toBe('inactive');

    // Reactivate Bob cleanly
    await user.click(screen.getByRole('button', { name: 'Activate' }));
    await user.click(screen.getByRole('button', { name: 'Confirm Activation' }));
    expect(await screen.findByText('active')).toBeInTheDocument();
    expect(server.accounts.get(bob.id)?.status).toBe('active');
  });

  it('displays server_verified Security Events exclusively and omits client_reported lock/unlock events', async () => {
    const server = new MockSecureVaultServer({
      id: '22222222-2222-4222-8222-222222222222',
      email: 'admin@securevault.local',
      password: 'AdminPassword#2026!',
      role: 'admin',
      loggedIn: true,
    });
    server.recordSeededAuditEvent(
      '11111111-1111-4111-8111-111111111111',
      'login_failed',
      'server_verified',
      {
        reason: 'invalid_credentials',
      },
    );
    server.recordSeededAuditEvent(
      '11111111-1111-4111-8111-111111111111',
      'vault_unlocked',
      'client_reported',
    );
    server.installFetchMock();

    const { container } = renderAppAt('/admin/security-events');
    expect(await screen.findByText('login_failed', {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getAllByText('server_verified').length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText('vault_unlocked')).not.toBeInTheDocument();
    await assertNoAxeViolations(container);
  });
});
