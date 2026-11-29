import { zodResolver } from '@hookform/resolvers/zod';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { useForm } from 'react-hook-form';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { AuthProvider, VaultStateProvider } from '@/app/providers';
import { AppRoutes } from '@/app/router/AppRouter';
import { FormPasswordField, FormTextField } from '@/components/forms';
import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { MeResponse } from '@/lib/api';
import { accountPasswordSchema, emailSchema } from '@/lib/validation';

async function assertNoAxeViolations(container: HTMLElement): Promise<void> {
  const results = await axe.run(container, {
    rules: {
      // Landmark/page-level checks are verified cleanly on routed app containers; exclude color-contrast in jsdom (no layout CSS engine).
      'color-contrast': { enabled: false },
    },
  });
  expect(results.violations).toEqual([]);
}

const VALID_USER: MeResponse = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'a11y@example.com',
  role: 'user',
  status: 'active',
  has_vault: true,
  created_at: '2026-11-29T10:00:00Z',
};

const a11yFormSchema = z.object({
  email: emailSchema,
  password: accountPasswordSchema,
});

function AccessibleFormFixture() {
  const { control, handleSubmit } = useForm<z.infer<typeof a11yFormSchema>>({
    resolver: zodResolver(a11yFormSchema),
    defaultValues: { email: '', password: '' },
  });

  return (
    <main>
      <h1>Accessible Form Controls</h1>
      <form
        onSubmit={(event) => {
          void handleSubmit(() => undefined)(event);
        }}
        noValidate
      >
        <FormTextField control={control} name="email" label="Account Email" required />
        <FormPasswordField control={control} name="password" label="Account Password" required />
        <Button type="submit">Continue</Button>
      </form>
    </main>
  );
}

describe('Accessibility Compliance (axe-core & ARIA Contracts)', () => {
  it('passes axe-core checks on public landing, auth placeholder, and authenticated AppShell', async () => {
    const publicRender = render(
      <TooltipProvider>
        <AuthProvider initialUser={null}>
          <VaultStateProvider>
            <MemoryRouter initialEntries={['/']}>
              <AppRoutes />
            </MemoryRouter>
          </VaultStateProvider>
        </AuthProvider>
      </TooltipProvider>,
    );
    await screen.findByRole('heading', { level: 1 });
    await assertNoAxeViolations(publicRender.container);
    publicRender.unmount();

    const authRender = render(
      <TooltipProvider>
        <AuthProvider initialUser={null}>
          <VaultStateProvider>
            <MemoryRouter initialEntries={['/login']}>
              <AppRoutes />
            </MemoryRouter>
          </VaultStateProvider>
        </AuthProvider>
      </TooltipProvider>,
    );
    await screen.findByRole('heading', { name: /Sign in to SecureVault/i });
    await assertNoAxeViolations(authRender.container);
    authRender.unmount();

    const shellRender = render(
      <TooltipProvider>
        <AuthProvider initialUser={VALID_USER}>
          <VaultStateProvider>
            <MemoryRouter initialEntries={['/app']}>
              <AppRoutes />
            </MemoryRouter>
          </VaultStateProvider>
        </AuthProvider>
      </TooltipProvider>,
    );
    await screen.findByRole('heading', { name: 'Overview', level: 1 });
    await assertNoAxeViolations(shellRender.container);
    shellRender.unmount();
  });

  it('passes axe-core checks on FormField error states and open Dialog landmarks', async () => {
    const user = userEvent.setup();
    const formRender = render(<AccessibleFormFixture />);

    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => {
      expect(screen.getAllByRole('alert').length).toBe(2);
    });
    await assertNoAxeViolations(formRender.container);
    formRender.unmount();

    const dialogRender = render(
      <Dialog open>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Accessible Modal</DialogTitle>
            <DialogDescription>Dialog ARIA title and description binding.</DialogDescription>
          </DialogHeader>
        </DialogContent>
      </Dialog>,
    );
    await assertNoAxeViolations(dialogRender.baseElement);
    dialogRender.unmount();
  });
});
