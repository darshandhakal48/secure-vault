import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AuthProvider, VaultStateProvider } from '@/app/providers';
import { AppRoutes } from '@/app/router/AppRouter';
import { AppToaster } from '@/components/feedback';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { MeResponse } from '@/lib/api';

function renderAtRoute(initialPath: string, initialUser?: MeResponse | null) {
  return render(
    <TooltipProvider>
      <AuthProvider initialUser={initialUser}>
        <VaultStateProvider>
          <MemoryRouter initialEntries={[initialPath]}>
            <AppRoutes />
            <AppToaster />
          </MemoryRouter>
        </VaultStateProvider>
      </AuthProvider>
    </TooltipProvider>,
  );
}

const REGULAR_USER: MeResponse = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'alice@example.com',
  role: 'user',
  status: 'active',
  has_vault: false,
  created_at: '2026-11-29T10:00:00Z',
};

const ADMIN_USER: MeResponse = {
  id: '22222222-2222-4222-8222-222222222222',
  email: 'admin@example.com',
  role: 'admin',
  status: 'active',
  has_vault: false,
  created_at: '2026-11-29T10:00:00Z',
};

describe('Application Routing, Layouts, and Server-Backed Auth Guards', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders public landing and security architecture pages when unauthenticated', async () => {
    const user = userEvent.setup();
    renderAtRoute('/', null);

    expect(
      await screen.findByRole('heading', {
        name: /Your credentials\. Encrypted\. Protected\. Under your control\./i,
      }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: /Read Security Architecture/i }));
    expect(
      await screen.findByRole('heading', {
        name: /Security Architecture & Documented Boundaries/i,
      }),
    ).toBeInTheDocument();
  });

  it('shows loading state before GET /api/v1/auth/me resolves and redirects 401 users to /login without loops', async () => {
    let rejectPending!: (value: Response) => void;
    const pendingMe = new Promise<Response>((resolve) => {
      rejectPending = resolve;
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === '/api/v1/auth/me') {
        return pendingMe;
      }
      return Promise.resolve(new Response('Not found', { status: 404 }));
    });

    renderAtRoute('/app');

    // Never flashes protected dashboard before auth resolution
    expect(screen.getByText('Verifying session…')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Overview' })).not.toBeInTheDocument();

    rejectPending(
      new Response(
        JSON.stringify({
          success: false,
          error: { code: 'UNAUTHORIZED', message: 'Authentication required' },
        }),
        { status: 401, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    expect(
      await screen.findByRole('heading', { name: /Sign in to SecureVault/i }),
    ).toBeInTheDocument();
  });

  it('allows Regular Users to navigate /app/* sidebar routes and blocks /admin/* routes', async () => {
    const user = userEvent.setup();
    renderAtRoute('/app', REGULAR_USER);

    expect(await screen.findByRole('heading', { name: 'Overview', level: 1 })).toBeInTheDocument();
    expect(screen.getByText('Vault Uninitialized')).toBeInTheDocument();

    for (const label of [
      'Vault',
      'Password Generator',
      'Security',
      'Activity History',
      'Settings',
    ]) {
      expect(screen.getByRole('link', { name: label })).toBeInTheDocument();
    }

    await user.click(screen.getByRole('link', { name: 'Vault' }));
    expect(await screen.findByRole('heading', { name: 'Vault', level: 1 })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Collapse sidebar' }));
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toBeInTheDocument();
  });

  it('redirects Regular Users away from /admin and authenticated Admins away from /app and /login', async () => {
    const first = renderAtRoute('/admin', REGULAR_USER);
    expect(await screen.findByRole('heading', { name: 'Overview', level: 1 })).toBeInTheDocument();
    first.unmount();

    const second = renderAtRoute('/app', ADMIN_USER);
    expect(
      await screen.findByRole('heading', { name: 'Admin Overview', level: 1 }),
    ).toBeInTheDocument();
    expect(screen.getByText('Administrator')).toBeInTheDocument();
    second.unmount();

    const third = renderAtRoute('/login', ADMIN_USER);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Admin Overview', level: 1 })).toBeInTheDocument();
    });
    third.unmount();
  });

  it('executes logout via POST /api/v1/auth/logout and renders 404 fallback on unknown routes', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === '/api/v1/auth/csrf') {
        return Promise.resolve(
          new Response(
            JSON.stringify({ success: true, data: { csrfToken: 'tok' }, message: 'ok' }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        );
      }
      if (url === '/api/v1/auth/logout') {
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: {}, message: 'Signed out' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        );
      }
      return Promise.resolve(new Response('Not found', { status: 404 }));
    });

    const shell = renderAtRoute('/app', REGULAR_USER);
    await screen.findByRole('heading', { name: 'Overview', level: 1 });

    await user.click(screen.getByRole('button', { name: 'Open account menu' }));
    const signOutItem = await screen.findByRole('menuitem', { name: 'Sign out' });
    await user.click(signOutItem);

    expect(
      await screen.findByRole('heading', { name: /Sign in to SecureVault/i }),
    ).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/v1/auth/logout',
      expect.objectContaining({ method: 'POST', credentials: 'include' }),
    );
    shell.unmount();

    renderAtRoute('/does-not-exist', null);
    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument();
  });
});
