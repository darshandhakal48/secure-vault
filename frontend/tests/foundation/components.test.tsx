import { zodResolver } from '@hookform/resolvers/zod';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useForm } from 'react-hook-form';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import {
  AppToaster,
  EmptyState,
  ErrorState,
  notify,
  PageLoadingState,
} from '@/components/feedback';
import { FormPasswordField, FormTextField } from '@/components/forms';
import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  Input,
  PasswordInput,
} from '@/components/ui';
import { accountPasswordSchema, emailSchema } from '@/lib/validation';

const sampleSchema = z.object({
  email: emailSchema,
  password: accountPasswordSchema,
});

type SampleValues = z.infer<typeof sampleSchema>;

function SampleValidationForm({ onValidSubmit }: { onValidSubmit: (vals: SampleValues) => void }) {
  const { control, handleSubmit } = useForm<SampleValues>({
    resolver: zodResolver(sampleSchema),
    defaultValues: { email: '', password: '' },
  });

  return (
    <form
      onSubmit={(event) => {
        void handleSubmit(onValidSubmit)(event);
      }}
      noValidate
    >
      <FormTextField control={control} name="email" label="Account Email" required />
      <FormPasswordField control={control} name="password" label="Account Password" required />
      <Button type="submit">Validate</Button>
    </form>
  );
}

describe('Shared UI, Form, Feedback, and Overlay Primitives', () => {
  it('supports Button loading state, disabled state, and accessible attributes', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();

    render(
      <div>
        <Button onClick={onClick}>Primary Action</Button>
        <Button loading onClick={onClick}>
          Saving
        </Button>
        <Button variant="destructive" disabled onClick={onClick}>
          Delete
        </Button>
      </div>,
    );

    const primary = screen.getByRole('button', { name: 'Primary Action' });
    const loading = screen.getByRole('button', { name: 'Saving' });
    const disabled = screen.getByRole('button', { name: 'Delete' });

    expect(loading).toBeDisabled();
    expect(loading).toHaveAttribute('aria-busy', 'true');
    expect(disabled).toBeDisabled();

    await user.click(primary);
    await user.click(loading);
    await user.click(disabled);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('masks PasswordInput by default and toggles visibility with accessible ARIA state', async () => {
    const user = userEvent.setup();

    render(
      <div>
        <Input aria-label="Service label" invalid readOnly defaultValue="Example" />
        <PasswordInput aria-label="Secret input" defaultValue="TestPassphrase!9" />
      </div>,
    );

    const textInput = screen.getByLabelText('Service label');
    expect(textInput).toHaveAttribute('aria-invalid', 'true');
    expect(textInput).toHaveAttribute('readonly');

    const secretInput = screen.getByLabelText('Secret input');
    expect(secretInput).toHaveAttribute('type', 'password');

    const toggle = screen.getByRole('button', { name: 'Show password' });
    expect(toggle).toHaveAttribute('aria-pressed', 'false');

    await user.click(toggle);
    expect(secretInput).toHaveAttribute('type', 'text');
    expect(screen.getByRole('button', { name: 'Hide password' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
  });

  it('opens Dialog with keyboard Escape close and DropdownMenu item selection', async () => {
    const user = userEvent.setup();
    const onMenuAction = vi.fn();

    render(
      <div>
        <Dialog>
          <DialogTrigger asChild>
            <Button>Open Modal</Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Confirm Action</DialogTitle>
              <DialogDescription>Dialog keyboard focus and escape test.</DialogDescription>
            </DialogHeader>
          </DialogContent>
        </Dialog>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="outline">Actions</Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent>
            <DropdownMenuItem onSelect={onMenuAction}>Inspect Profile</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>,
    );

    const openBtn = screen.getByRole('button', { name: 'Open Modal' });
    await user.click(openBtn);
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText('Confirm Action')).toBeInTheDocument();

    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: 'Actions' }));
    const item = await screen.findByRole('menuitem', { name: 'Inspect Profile' });
    await user.click(item);
    expect(onMenuAction).toHaveBeenCalledTimes(1);
  });

  it('links FormField labels, descriptions, and Zod validation alerts properly', async () => {
    const user = userEvent.setup();
    const onValid = vi.fn();

    render(<SampleValidationForm onValidSubmit={onValid} />);

    await user.click(screen.getByRole('button', { name: 'Validate' }));

    const alerts = await screen.findAllByRole('alert');
    expect(alerts.length).toBe(2);
    expect(screen.getByLabelText(/Account Email/)).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByLabelText(/Account Password/)).toHaveAttribute('aria-invalid', 'true');
    expect(onValid).not.toHaveBeenCalled();

    await user.type(screen.getByLabelText(/Account Email/), 'ALICE@Example.com');
    await user.type(screen.getByLabelText(/Account Password/), 'ValidPassphrase123!');
    await user.click(screen.getByRole('button', { name: 'Validate' }));

    await waitFor(() => {
      expect(onValid).toHaveBeenCalledWith(
        {
          email: 'alice@example.com',
          password: 'ValidPassphrase123!',
        },
        expect.anything(),
      );
    });
  });

  it('renders Loading, Empty, Error states, and Sonner toast feedback cleanly', async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();

    render(
      <div>
        <PageLoadingState label="Checking auth" />
        <EmptyState title="No items" description="Create your first entry." />
        <ErrorState
          kind="network"
          message="Backend unreachable"
          requestId="req-123"
          onRetry={onRetry}
        />
        <Button onClick={() => notify.success('Action completed')}>Trigger Toast</Button>
        <AppToaster />
      </div>,
    );

    expect(screen.getByText('Checking auth')).toBeInTheDocument();
    expect(screen.getByText('No items')).toBeInTheDocument();
    expect(screen.getByText(/Request ID: req-123/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onRetry).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Trigger Toast' }));
    expect(await screen.findByText('Action completed')).toBeInTheDocument();
  });
});
