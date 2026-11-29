import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { clearCsrfCache } from '@/lib/api';

import { MockSecureVaultServer, renderAppAt } from './test-harness';

describe('Phase 09 — Encrypted Vault CRUD, Client Search, Reveal/Copy & Quarantined Decryption Failures', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    clearCsrfCache();
    localStorage.clear();
    sessionStorage.clear();
    document.cookie = '';
  });

  it(
    'executes Scenario 1 & 2 end-to-end (init -> create -> lock -> unlock -> local search -> reveal/copy -> edit -> delete) with zero plaintext leakage',
    { timeout: 30_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'alice@example.com',
        password: 'AccountSecretPass123!',
        loggedIn: true,
      });
      server.installFetchMock();

      const masterPass = 'Vault-Master-Secret-Key-1!';
      const secretItemPassword = 'GitHub!SuperSecretPassword99';
      const updatedItemPassword = 'GitHub!RotatedPassword2026!';
      const user = userEvent.setup();

      let clipboardValue = '';
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: {
          writeText: vi.fn((text: string) => {
            clipboardValue = text;
            return Promise.resolve();
          }),
          readText: vi.fn(() => Promise.resolve(clipboardValue)),
        },
      });
      Object.defineProperty(navigator, 'permissions', {
        configurable: true,
        value: {
          query: vi.fn(() => Promise.resolve({ state: 'granted' })),
        },
      });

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

      // Navigate to Create Credential
      const addLinks = screen.getAllByRole('link', { name: /Add Password/i });
      await user.click(addLinks[0]!);
      expect(
        await screen.findByRole('heading', { name: 'Create Encrypted Credential' }),
      ).toBeInTheDocument();

      await user.type(screen.getByLabelText(/^Service Name/i), 'GitHub Enterprise');
      await user.type(screen.getByLabelText(/^Website URL/i), 'https://github.com');
      await user.type(screen.getByLabelText(/^Username or Email/i), 'alice-dev');
      await user.type(screen.getByLabelText(/^Password/i), secretItemPassword);
      await user.type(screen.getByLabelText(/^Tags/i), 'work, git');
      await user.type(screen.getByLabelText(/^Private Notes/i), 'Top secret private note');
      await user.click(screen.getByRole('button', { name: 'Encrypt & Save Credential' }));

      // Opens Detail View directly after creation
      expect(await screen.findByRole('heading', { name: 'GitHub Enterprise' })).toBeInTheDocument();
      expect(screen.getByTestId('credential-password-display')).toHaveTextContent('••••••••••••');

      // Verify POST /api/v1/vault/items carried strictly ciphertext/nonce/id/schema_version
      const createReq = server.requests.find(
        (r) => r.method === 'POST' && r.url === '/api/v1/vault/items',
      );
      expect(createReq).toBeDefined();
      expect(createReq?.bodyText).not.toContain('GitHub Enterprise');
      expect(createReq?.bodyText).not.toContain('alice-dev');
      expect(createReq?.bodyText).not.toContain(secretItemPassword);
      expect(createReq?.bodyText).not.toContain('Top secret private note');
      const createdBody = JSON.parse(createReq?.bodyText ?? '{}') as Record<string, unknown>;
      expect(Object.keys(createdBody).sort()).toEqual([
        'ciphertext',
        'id',
        'nonce',
        'schema_version',
      ]);

      // Lock Vault -> decrypted detail disappears immediately -> unlock again -> original entry decrypts cleanly
      await user.click(screen.getAllByRole('button', { name: 'Lock Vault' })[0]!);
      expect(
        await screen.findByRole('heading', { name: /Unlock Your Vault/i }),
      ).toBeInTheDocument();
      expect(screen.queryByText('Top secret private note')).not.toBeInTheDocument();

      await user.type(screen.getByLabelText(/^Master Password/i), masterPass);
      await user.click(screen.getByRole('button', { name: /Unlock Vault/i }));

      expect(
        await screen.findByRole('heading', { name: 'GitHub Enterprise' }, { timeout: 5000 }),
      ).toBeInTheDocument();

      // Reveal & Copy password
      await user.click(screen.getByRole('button', { name: 'Reveal password' }));
      expect(screen.getByTestId('credential-password-display')).toHaveTextContent(
        secretItemPassword,
      );
      await user.click(screen.getByRole('button', { name: 'Copy password' }));
      await waitFor(() => {
        expect(clipboardValue).toBe(secretItemPassword);
      });

      // Go to Vault list and verify purely client-side search makes zero network requests
      await user.click(screen.getAllByRole('link', { name: 'Vault' })[0]!);
      const searchInput = await screen.findByLabelText(
        'Search decrypted Credentials locally',
        {},
        { timeout: 5000 },
      );
      expect(await screen.findByText('GitHub Enterprise')).toBeInTheDocument();
      const requestCountBeforeSearch = server.requests.length;

      await user.type(searchInput, 'nomatch');
      expect(screen.getByText('No matching Credentials')).toBeInTheDocument();
      await user.clear(searchInput);
      await user.type(searchInput, 'GitHub');
      expect(screen.getByText('GitHub Enterprise')).toBeInTheDocument();
      expect(server.requests.length).toBe(requestCountBeforeSearch);

      // Open detail and Edit
      await user.click(screen.getByRole('link', { name: 'Open' }));
      await screen.findByRole('heading', { name: 'GitHub Enterprise' });
      await user.click(screen.getByRole('button', { name: 'Edit' }));

      const editPwdInput = screen.getByLabelText(/^Password/i);
      await user.clear(editPwdInput);
      await user.type(editPwdInput, updatedItemPassword);
      await user.click(screen.getByRole('button', { name: 'Save & Re-Encrypt' }));

      await screen.findByRole('button', { name: 'Reveal password' });
      await user.click(screen.getByRole('button', { name: 'Reveal password' }));
      expect(screen.getByTestId('credential-password-display')).toHaveTextContent(
        updatedItemPassword,
      );

      // Verify PUT /api/v1/vault/items/:id sent ciphertext only
      const putReq = server.requests.find(
        (r) => r.method === 'PUT' && r.url.startsWith('/api/v1/vault/items/'),
      );
      expect(putReq).toBeDefined();
      expect(putReq?.bodyText).not.toContain(updatedItemPassword);

      // Delete with confirmation dialog
      await user.click(screen.getByRole('button', { name: 'Delete' }));
      expect(screen.getByRole('alertdialog')).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Delete Credential' }));

      expect(await screen.findByText('No Credentials in Vault')).toBeInTheDocument();
      expect(server.itemsById.size).toBe(0);
    },
  );

  it(
    'quarantines tampered/cross-item AAD-mismatched Vault Items safely without partial plaintext leaks (SEC-11)',
    { timeout: 20_000 },
    async () => {
      const server = new MockSecureVaultServer({
        email: 'alice@example.com',
        password: 'AccountSecretPass123!',
        loggedIn: true,
      });
      server.installFetchMock();

      const masterPass = 'Vault-Master-Secret-Key-1!';
      const user = userEvent.setup();
      renderAppAt('/app');

      // Initialize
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

      // Inject a tampered VaultItemDto into mock PostgreSQL storage and lock -> unlock
      const vault = [...server.vaultByUserId.values()][0]!;
      const tamperedId = '33333333-3333-4333-8333-333333333333';
      server.itemsById.set(tamperedId, {
        id: tamperedId,
        vault_id: vault.id,
        user_id: vault.user_id,
        ciphertext: btoa('tampered-ciphertext-payload-123456'),
        nonce: btoa('123456789012'),
        schema_version: 1,
        created_at: '2026-11-29T10:00:00Z',
        updated_at: '2026-11-29T10:00:00Z',
      });

      await user.click(screen.getAllByRole('button', { name: 'Lock Vault' })[0]!);
      await user.type(screen.getByLabelText(/^Master Password/i), masterPass);
      await user.click(screen.getByRole('button', { name: /Unlock Vault/i }));

      expect(
        await screen.findByText(
          /1 Vault Item\(s\) failed AES-256-GCM integrity verification/i,
          {},
          { timeout: 5000 },
        ),
      ).toBeInTheDocument();

      await user.click(screen.getByRole('link', { name: 'Review Vault' }));
      expect(await screen.findByText('Quarantined Vault Items')).toBeInTheDocument();
      expect(screen.getByText(tamperedId)).toBeInTheDocument();

      await user.click(screen.getByRole('button', { name: 'Delete Corrupted Item' }));
      await user.click(await screen.findByRole('button', { name: 'Delete Permanently' }));

      await waitFor(() => {
        expect(server.itemsById.has(tamperedId)).toBe(false);
      });
    },
  );
});
