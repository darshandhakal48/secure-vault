import { render, type RenderResult } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';

import { AuthProvider, VaultStateProvider } from '@/app/providers';
import { AppRoutes } from '@/app/router/AppRouter';
import { AppToaster } from '@/components/feedback';
import { TooltipProvider } from '@/components/ui/tooltip';
import type {
  ActivityEventDto,
  MeResponse,
  SessionSummaryDto,
  VaultDto,
  VaultItemDto,
} from '@/lib/api';
import type { KdfWorkerLike } from '@/lib/crypto';
import { processWorkerKdfRequest, type WorkerKdfResponse } from '@/lib/crypto/kdf.worker.ts';

export const createJsdomKdfWorker = (): KdfWorkerLike => {
  const worker: KdfWorkerLike = {
    onmessage: null,
    onerror: null,
    postMessage(request) {
      void processWorkerKdfRequest(request, (response: WorkerKdfResponse) => {
        worker.onmessage?.({ data: response } as MessageEvent<WorkerKdfResponse>);
      });
    },
    terminate: vi.fn(),
  };
  return worker;
};

export interface CapturedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly bodyText: string | null;
}

interface StoredAccount {
  readonly id: string;
  email: string;
  password: string;
  role: 'user' | 'admin';
  status: 'active' | 'inactive';
  createdAt: string;
}

/**
 * In-memory stateful SecureVault HTTP backend double used in jsdom integration tests
 * to verify real Phase 06 browser cryptography, CSRF handshake, HttpOnly session state,
 * opaque ciphertext storage, atomic re-encryption, and zero plaintext transmission.
 */
export class MockSecureVaultServer {
  public readonly requests: CapturedRequest[] = [];
  public accounts = new Map<string, StoredAccount>();
  public currentUserId: string | null = null;
  public currentSessionId: string | null = null;
  public csrfCounter = 0;
  public currentCsrfToken = '';
  public sessions: SessionSummaryDto[] = [];
  public vaultByUserId = new Map<string, VaultDto>();
  public itemsById = new Map<string, VaultItemDto>();
  public activityByUserId = new Map<string, ActivityEventDto[]>();
  public forceNextMeUnauthorized = false;
  public rateLimitLogin = false;

  public constructor(seedUser?: {
    readonly id?: string;
    readonly email: string;
    readonly password: string;
    readonly role?: 'user' | 'admin';
    readonly loggedIn?: boolean;
  }) {
    if (seedUser) {
      const id = seedUser.id ?? '11111111-1111-4111-8111-111111111111';
      this.accounts.set(id, {
        id,
        email: seedUser.email.toLowerCase(),
        password: seedUser.password,
        role: seedUser.role ?? 'user',
        status: 'active',
        createdAt: '2026-11-29T10:00:00Z',
      });
      if (seedUser.loggedIn !== false) {
        this.openSessionFor(id);
      }
    }
  }

  public seedAdditionalAccount(account: {
    readonly id?: string;
    readonly email: string;
    readonly password: string;
    readonly role?: 'user' | 'admin';
    readonly status?: 'active' | 'inactive';
  }): StoredAccount {
    const id = account.id ?? globalThis.crypto.randomUUID();
    const record: StoredAccount = {
      id,
      email: account.email.toLowerCase(),
      password: account.password,
      role: account.role ?? 'user',
      status: account.status ?? 'active',
      createdAt: '2026-11-29T10:00:00Z',
    };
    this.accounts.set(id, record);
    return record;
  }

  public recordSeededAuditEvent(
    userId: string | null,
    event_type: string,
    event_source: 'server_verified' | 'client_reported',
    metadata: Record<string, unknown> = {},
  ): void {
    const row: ActivityEventDto = {
      id: globalThis.crypto.randomUUID(),
      event_type,
      event_source,
      metadata,
      created_at: new Date().toISOString(),
    };
    const key = userId ?? '__anon__';
    const existing = this.activityByUserId.get(key) ?? [];
    this.activityByUserId.set(key, [row, ...existing]);
  }

  private openSessionFor(userId: string): void {
    const sessId = globalThis.crypto.randomUUID();
    this.sessions = this.sessions.map((s) => ({ ...s, is_current: false }));
    this.sessions.unshift({
      id: sessId,
      is_current: true,
      created_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      revoked_at: null,
    });
    this.currentUserId = userId;
    this.currentSessionId = sessId;
  }

  private appendActivity(
    userId: string,
    event_type: string,
    event_source: 'server_verified' | 'client_reported',
    metadata: Record<string, unknown> = {},
  ): ActivityEventDto {
    const row: ActivityEventDto = {
      id: globalThis.crypto.randomUUID(),
      event_type,
      event_source,
      metadata,
      created_at: new Date().toISOString(),
    };
    const existing = this.activityByUserId.get(userId) ?? [];
    this.activityByUserId.set(userId, [row, ...existing]);
    return row;
  }

  private findAccountByEmail(email: string): StoredAccount | undefined {
    const target = email.trim().toLowerCase();
    for (const acc of this.accounts.values()) {
      if (acc.email === target) {
        return acc;
      }
    }
    return undefined;
  }

  private json(status: number, body: unknown): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: {
        'Content-Type': 'application/json',
        'x-request-id': globalThis.crypto.randomUUID(),
      },
    });
  }

  private error(status: number, code: string, message: string): Response {
    return this.json(status, {
      success: false,
      error: { code, message },
    });
  }

  private readString(payload: Record<string, unknown>, key: string): string {
    const val = payload[key];
    return typeof val === 'string' ? val : '';
  }

  public installFetchMock(): ReturnType<typeof vi.spyOn> {
    return vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      return Promise.resolve(this.handleRequest(input, init));
    });
  }

  private handleRequest(input: RequestInfo | URL, init?: RequestInit): Response {
    const rawUrl =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? 'GET').toUpperCase();
    const bodyText = typeof init?.body === 'string' ? init.body : null;
    const headerMap: Record<string, string> = {};
    if (init?.headers instanceof Headers) {
      init.headers.forEach((v, k) => {
        headerMap[k.toLowerCase()] = v;
      });
    }

    this.requests.push({ method, url: rawUrl, headers: headerMap, bodyText });

    const parsedUrl = new URL(rawUrl, 'http://localhost:5173');
    const pathname = parsedUrl.pathname;

    if (pathname === '/api/v1/auth/csrf' && method === 'GET') {
      this.csrfCounter += 1;
      this.currentCsrfToken = `csrf-tok-${this.csrfCounter}`;
      document.cookie = `sv_csrf=${this.currentCsrfToken}; path=/`;
      return this.json(200, {
        success: true,
        data: { csrfToken: this.currentCsrfToken },
        message: 'CSRF issued',
      });
    }

    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      const sentCsrf = headerMap['x-csrf-token'];
      if (!sentCsrf || sentCsrf !== this.currentCsrfToken) {
        return this.error(403, 'CSRF_INVALID', 'Invalid or missing CSRF token');
      }
    }

    const payload = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {};

    if (pathname === '/api/v1/auth/register' && method === 'POST') {
      const email = this.readString(payload, 'email').trim().toLowerCase();
      const password = this.readString(payload, 'password');
      if ('name' in payload) {
        return this.error(400, 'VALIDATION_ERROR', 'Unexpected field: name');
      }
      if (this.findAccountByEmail(email)) {
        return this.error(409, 'CONFLICT', 'Email is already registered');
      }
      const id = globalThis.crypto.randomUUID();
      this.accounts.set(id, {
        id,
        email,
        password,
        role: 'user',
        status: 'active',
        createdAt: new Date().toISOString(),
      });
      this.appendActivity(id, 'user_registered', 'server_verified');
      return this.json(201, {
        success: true,
        data: { id, email, role: 'user' },
        message: 'Registered',
      });
    }

    if (pathname === '/api/v1/auth/login' && method === 'POST') {
      if (this.rateLimitLogin) {
        return this.error(429, 'RATE_LIMITED', 'Too many login requests');
      }
      const email = this.readString(payload, 'email');
      const password = this.readString(payload, 'password');
      const acc = this.findAccountByEmail(email);
      if (!acc || acc.password !== password || acc.status !== 'active') {
        return this.error(401, 'UNAUTHORIZED', 'Invalid credentials');
      }
      this.openSessionFor(acc.id);
      this.csrfCounter += 1;
      this.currentCsrfToken = `csrf-tok-${this.csrfCounter}`;
      document.cookie = `sv_csrf=${this.currentCsrfToken}; path=/`;
      this.appendActivity(acc.id, 'login_success', 'server_verified');
      return this.json(200, {
        success: true,
        data: {
          user: {
            id: acc.id,
            email: acc.email,
            role: acc.role,
            status: acc.status,
            has_vault: this.vaultByUserId.has(acc.id),
          },
        },
        message: 'Signed in',
      });
    }

    if (pathname === '/api/v1/auth/me' && method === 'GET') {
      if (this.forceNextMeUnauthorized || !this.currentUserId) {
        this.forceNextMeUnauthorized = false;
        this.currentUserId = null;
        return this.error(401, 'UNAUTHORIZED', 'Authentication required');
      }
      const acc = this.accounts.get(this.currentUserId);
      if (!acc || acc.status !== 'active') {
        return this.error(401, 'UNAUTHORIZED', 'Authentication required');
      }
      const me: MeResponse = {
        id: acc.id,
        email: acc.email,
        role: acc.role,
        status: acc.status,
        has_vault: this.vaultByUserId.has(acc.id),
        created_at: acc.createdAt,
      };
      return this.json(200, { success: true, data: me, message: 'Authenticated' });
    }

    if (!this.currentUserId) {
      return this.error(401, 'UNAUTHORIZED', 'Authentication required');
    }

    const authUser = this.accounts.get(this.currentUserId);
    if (!authUser) {
      return this.error(401, 'UNAUTHORIZED', 'Authentication required');
    }

    if (pathname === '/api/v1/auth/logout' && method === 'POST') {
      this.appendActivity(authUser.id, 'logout', 'server_verified');
      this.sessions = this.sessions.map((s) =>
        s.id === this.currentSessionId
          ? { ...s, is_current: false, revoked_at: new Date().toISOString() }
          : s,
      );
      this.currentUserId = null;
      this.currentSessionId = null;
      return this.json(200, { success: true, data: {}, message: 'Signed out' });
    }

    if (pathname === '/api/v1/auth/sessions' && method === 'GET') {
      return this.json(200, {
        success: true,
        data: { sessions: this.sessions },
        message: 'Sessions',
      });
    }

    if (pathname.startsWith('/api/v1/auth/sessions/') && method === 'DELETE') {
      const sessId = pathname.slice('/api/v1/auth/sessions/'.length);
      const target = this.sessions.find((s) => s.id === sessId);
      if (!target) {
        return this.error(404, 'NOT_FOUND', 'Session not found');
      }
      const isCurrent = target.is_current;
      this.sessions = this.sessions.map((s) =>
        s.id === sessId ? { ...s, is_current: false, revoked_at: new Date().toISOString() } : s,
      );
      this.appendActivity(authUser.id, 'session_revoked', 'server_verified');
      if (isCurrent) {
        this.currentUserId = null;
        this.currentSessionId = null;
      }
      return this.json(200, {
        success: true,
        data: { id: sessId, is_current: isCurrent },
        message: 'Revoked',
      });
    }

    if (pathname === '/api/v1/auth/change-password' && method === 'POST') {
      if (payload['current_password'] !== authUser.password) {
        return this.error(401, 'UNAUTHORIZED', 'Current password incorrect');
      }
      authUser.password = String(payload['new_password']);
      this.sessions = this.sessions.map((s) => ({
        ...s,
        is_current: false,
        revoked_at: s.revoked_at ?? new Date().toISOString(),
      }));
      this.appendActivity(authUser.id, 'account_password_changed', 'server_verified');
      this.currentUserId = null;
      this.currentSessionId = null;
      return this.json(200, { success: true, data: {}, message: 'Password changed' });
    }

    if (pathname.startsWith('/api/v1/vault') && authUser.role !== 'user') {
      return this.error(403, 'FORBIDDEN', 'Administrators cannot access Vault routes');
    }

    if (pathname === '/api/v1/vault' && method === 'POST') {
      if (this.vaultByUserId.has(authUser.id)) {
        return this.error(409, 'CONFLICT', 'Vault already initialized');
      }
      const now = new Date().toISOString();
      const vault: VaultDto = {
        id: globalThis.crypto.randomUUID(),
        user_id: authUser.id,
        kdf_algorithm: payload['kdf_algorithm'] as VaultDto['kdf_algorithm'],
        kdf_params: payload['kdf_params'] as VaultDto['kdf_params'],
        kdf_salt: String(payload['kdf_salt']),
        encryption_algorithm: payload['encryption_algorithm'] as VaultDto['encryption_algorithm'],
        encrypted_sentinel: String(payload['encrypted_sentinel']),
        verification_nonce: String(payload['verification_nonce']),
        key_version: 1,
        created_at: now,
        updated_at: now,
      };
      this.vaultByUserId.set(authUser.id, vault);
      this.appendActivity(authUser.id, 'vault_initialized', 'server_verified', {
        vault_id: vault.id,
        key_version: 1,
      });
      return this.json(201, { success: true, data: vault, message: 'Initialized' });
    }

    if (pathname === '/api/v1/vault' && method === 'GET') {
      const vault = this.vaultByUserId.get(authUser.id);
      if (!vault) {
        return this.error(404, 'NOT_FOUND', 'Vault not found');
      }
      return this.json(200, { success: true, data: vault, message: 'Vault' });
    }

    if (pathname === '/api/v1/vault/items' && method === 'GET') {
      const vault = this.vaultByUserId.get(authUser.id);
      if (!vault) {
        return this.error(404, 'NOT_FOUND', 'Vault not found');
      }
      const limit = Number(parsedUrl.searchParams.get('limit') ?? '200');
      const offset = Number(parsedUrl.searchParams.get('offset') ?? '0');
      const userItems = [...this.itemsById.values()]
        .filter((i) => i.user_id === authUser.id && i.vault_id === vault.id)
        .slice(offset, offset + limit);
      return this.json(200, {
        success: true,
        data: { items: userItems },
        message: 'Items',
      });
    }

    if (pathname === '/api/v1/vault/items' && method === 'POST') {
      const vault = this.vaultByUserId.get(authUser.id);
      if (!vault) {
        return this.error(404, 'NOT_FOUND', 'Vault not found');
      }
      const id = String(payload['id']);
      if (this.itemsById.has(id)) {
        return this.error(409, 'CONFLICT', 'Duplicate item ID');
      }
      const now = new Date().toISOString();
      const item: VaultItemDto = {
        id,
        vault_id: vault.id,
        user_id: authUser.id,
        ciphertext: String(payload['ciphertext']),
        nonce: String(payload['nonce']),
        schema_version: Number(payload['schema_version']),
        created_at: now,
        updated_at: now,
      };
      this.itemsById.set(id, item);
      this.appendActivity(authUser.id, 'vault_item_created', 'server_verified', {
        item_id: id,
        vault_id: vault.id,
      });
      return this.json(201, { success: true, data: item, message: 'Created' });
    }

    if (pathname.startsWith('/api/v1/vault/items/')) {
      const itemId = pathname.slice('/api/v1/vault/items/'.length);
      const existing = this.itemsById.get(itemId);
      if (!existing || existing.user_id !== authUser.id) {
        return this.error(404, 'NOT_FOUND', 'Vault item not found');
      }
      if (method === 'GET') {
        return this.json(200, { success: true, data: existing, message: 'Retrieved' });
      }
      if (method === 'PUT') {
        const updated: VaultItemDto = {
          ...existing,
          ciphertext: String(payload['ciphertext']),
          nonce: String(payload['nonce']),
          schema_version: Number(payload['schema_version']),
          updated_at: new Date().toISOString(),
        };
        this.itemsById.set(itemId, updated);
        this.appendActivity(authUser.id, 'vault_item_updated', 'server_verified', {
          item_id: itemId,
        });
        return this.json(200, { success: true, data: updated, message: 'Updated' });
      }
      if (method === 'DELETE') {
        this.itemsById.delete(itemId);
        this.appendActivity(authUser.id, 'vault_item_deleted', 'server_verified', {
          item_id: itemId,
        });
        return this.json(200, { success: true, data: {}, message: 'Deleted' });
      }
    }

    if (pathname === '/api/v1/vault/re-encrypt' && method === 'PUT') {
      const vault = this.vaultByUserId.get(authUser.id);
      if (!vault) {
        return this.error(404, 'NOT_FOUND', 'Vault not found');
      }
      if (Number(payload['expected_key_version']) !== vault.key_version) {
        return this.error(409, 'CONFLICT', 'Key version mismatch');
      }
      const submitted = payload['items'] as Array<{
        id: string;
        ciphertext: string;
        nonce: string;
        schema_version: number;
      }>;
      const owned = [...this.itemsById.values()].filter((i) => i.user_id === authUser.id);
      if (submitted.length !== owned.length) {
        return this.error(409, 'CONFLICT', 'Item set mismatch');
      }
      const now = new Date().toISOString();
      for (const item of submitted) {
        const prev = this.itemsById.get(item.id);
        if (!prev || prev.user_id !== authUser.id) {
          return this.error(409, 'CONFLICT', 'Item set mismatch');
        }
        this.itemsById.set(item.id, {
          ...prev,
          ciphertext: item.ciphertext,
          nonce: item.nonce,
          schema_version: item.schema_version,
          updated_at: now,
        });
      }
      const updatedVault: VaultDto = {
        ...vault,
        kdf_algorithm: payload['kdf_algorithm'] as VaultDto['kdf_algorithm'],
        kdf_params: payload['kdf_params'] as VaultDto['kdf_params'],
        kdf_salt: String(payload['kdf_salt']),
        encrypted_sentinel: String(payload['encrypted_sentinel']),
        verification_nonce: String(payload['verification_nonce']),
        key_version: vault.key_version + 1,
        updated_at: now,
      };
      this.vaultByUserId.set(authUser.id, updatedVault);
      this.appendActivity(authUser.id, 'vault_reencrypted', 'server_verified', {
        previous_key_version: vault.key_version,
        new_key_version: updatedVault.key_version,
      });
      return this.json(200, { success: true, data: updatedVault, message: 'Re-encrypted' });
    }

    if (pathname === '/api/v1/activity' && method === 'GET') {
      const limit = Number(parsedUrl.searchParams.get('limit') ?? '50');
      const offset = Number(parsedUrl.searchParams.get('offset') ?? '0');
      const list = this.activityByUserId.get(authUser.id) ?? [];
      return this.json(200, {
        success: true,
        data: {
          events: list.slice(offset, offset + limit),
          total: list.length,
          limit,
          offset,
        },
        message: 'Activity',
      });
    }

    if (pathname === '/api/v1/activity/events' && method === 'POST') {
      const eventType = this.readString(payload, 'event_type');
      if (!['vault_unlocked', 'vault_locked_manual', 'vault_locked_auto'].includes(eventType)) {
        return this.error(422, 'VALIDATION_ERROR', 'Unsupported client event type');
      }
      const recorded = this.appendActivity(authUser.id, eventType, 'client_reported');
      return this.json(201, { success: true, data: recorded, message: 'Recorded' });
    }

    if (pathname.startsWith('/api/v1/admin/')) {
      if (authUser.role !== 'admin') {
        return this.error(403, 'FORBIDDEN', 'Administrator role required');
      }

      if (pathname === '/api/v1/admin/dashboard' && method === 'GET') {
        const allUsers = [...this.accounts.values()];
        const allEvents = [...this.activityByUserId.values()].flat();
        const failedLogins24h = allEvents.filter(
          (e) => e.event_source === 'server_verified' && e.event_type === 'login_failed',
        ).length;
        return this.json(200, {
          success: true,
          data: {
            total_users: allUsers.length,
            active_users: allUsers.filter((u) => u.status === 'active').length,
            inactive_users: allUsers.filter((u) => u.status === 'inactive').length,
            initialized_vaults: this.vaultByUserId.size,
            total_vault_items: this.itemsById.size,
            failed_logins_24h: failedLogins24h,
            rate_limit_events_24h: 0,
          },
          message: 'Admin dashboard retrieved successfully',
        });
      }

      if (pathname === '/api/v1/admin/users' && method === 'GET') {
        const search = (parsedUrl.searchParams.get('search') ?? '').trim().toLowerCase();
        const statusFilter = parsedUrl.searchParams.get('status') ?? '';
        const limit = Number(parsedUrl.searchParams.get('limit') ?? '25');
        const offset = Number(parsedUrl.searchParams.get('offset') ?? '0');

        const matched = [...this.accounts.values()]
          .filter(
            (u) =>
              (!search || u.email.includes(search)) && (!statusFilter || u.status === statusFilter),
          )
          .map((u) => ({
            id: u.id,
            email: u.email,
            role: u.role,
            status: u.status,
            has_vault: this.vaultByUserId.has(u.id),
            created_at: u.createdAt,
            updated_at: u.createdAt,
          }));

        return this.json(200, {
          success: true,
          data: {
            users: matched.slice(offset, offset + limit),
            total: matched.length,
            limit,
            offset,
          },
          message: 'Admin users retrieved successfully',
        });
      }

      const statusMatch = pathname.match(/^\/api\/v1\/admin\/users\/([^/]+)\/status$/);
      if (statusMatch && method === 'PATCH') {
        const targetId = decodeURIComponent(statusMatch[1]!);
        if (targetId === authUser.id) {
          return this.error(
            403,
            'FORBIDDEN',
            'Administrators cannot modify their own account status',
          );
        }
        const target = this.accounts.get(targetId);
        if (!target) {
          return this.error(404, 'NOT_FOUND', 'Account not found');
        }
        const nextStatus = this.readString(payload, 'status') as 'active' | 'inactive';
        target.status = nextStatus;
        this.appendActivity(authUser.id, 'admin_user_status_changed', 'server_verified', {
          target_user_id: target.id,
          new_status: nextStatus,
          revoked_sessions: nextStatus === 'inactive' ? 1 : 0,
        });
        return this.json(200, {
          success: true,
          data: {
            id: target.id,
            email: target.email,
            role: target.role,
            status: target.status,
            revoked_sessions: nextStatus === 'inactive' ? 1 : 0,
          },
          message: 'User account status updated',
        });
      }

      if (pathname === '/api/v1/admin/security-events' && method === 'GET') {
        const eventTypeFilter = parsedUrl.searchParams.get('event_type') ?? '';
        const limit = Number(parsedUrl.searchParams.get('limit') ?? '50');
        const offset = Number(parsedUrl.searchParams.get('offset') ?? '0');

        const allServerEvents = [...this.activityByUserId.entries()]
          .flatMap(([uid, list]) =>
            list
              .filter((ev) => ev.event_source === 'server_verified')
              .map((ev) => ({
                id: ev.id,
                user_id: uid === '__anon__' ? null : uid,
                event_type: ev.event_type,
                ip_address: '127.0.0.1',
                metadata: ev.metadata,
                created_at: ev.created_at,
              })),
          )
          .filter((ev) => !eventTypeFilter || ev.event_type === eventTypeFilter);

        return this.json(200, {
          success: true,
          data: {
            events: allServerEvents.slice(offset, offset + limit),
            total: allServerEvents.length,
            limit,
            offset,
          },
          message: 'Security events retrieved successfully',
        });
      }
    }

    if (pathname.startsWith('/api/v1/admin/')) {
      if (authUser.role !== 'admin') {
        return this.error(403, 'FORBIDDEN', 'Administrator role required');
      }

      if (pathname === '/api/v1/admin/dashboard' && method === 'GET') {
        const allUsers = [...this.accounts.values()];
        const allEvents = [...this.activityByUserId.values()].flat();
        const failedLogins24h = allEvents.filter(
          (e) => e.event_source === 'server_verified' && e.event_type === 'login_failed',
        ).length;
        return this.json(200, {
          success: true,
          data: {
            total_users: allUsers.length,
            active_users: allUsers.filter((u) => u.status === 'active').length,
            inactive_users: allUsers.filter((u) => u.status === 'inactive').length,
            initialized_vaults: this.vaultByUserId.size,
            total_vault_items: this.itemsById.size,
            failed_logins_24h: failedLogins24h,
            rate_limit_events_24h: 0,
          },
          message: 'Admin dashboard retrieved successfully',
        });
      }

      if (pathname === '/api/v1/admin/users' && method === 'GET') {
        const search = (parsedUrl.searchParams.get('search') ?? '').trim().toLowerCase();
        const statusFilter = parsedUrl.searchParams.get('status') ?? '';
        const limit = Number(parsedUrl.searchParams.get('limit') ?? '25');
        const offset = Number(parsedUrl.searchParams.get('offset') ?? '0');

        const matched = [...this.accounts.values()]
          .filter(
            (u) =>
              (!search || u.email.includes(search)) && (!statusFilter || u.status === statusFilter),
          )
          .map((u) => ({
            id: u.id,
            email: u.email,
            role: u.role,
            status: u.status,
            has_vault: this.vaultByUserId.has(u.id),
            created_at: u.createdAt,
            updated_at: u.createdAt,
          }));

        return this.json(200, {
          success: true,
          data: {
            users: matched.slice(offset, offset + limit),
            total: matched.length,
            limit,
            offset,
          },
          message: 'Admin users retrieved successfully',
        });
      }

      const statusMatch = pathname.match(/^\/api\/v1\/admin\/users\/([^/]+)\/status$/);
      if (statusMatch && method === 'PATCH') {
        const targetId = decodeURIComponent(statusMatch[1]!);
        if (targetId === authUser.id) {
          return this.error(
            403,
            'FORBIDDEN',
            'Administrators cannot modify their own account status',
          );
        }
        const target = this.accounts.get(targetId);
        if (!target) {
          return this.error(404, 'NOT_FOUND', 'Account not found');
        }
        const nextStatus = this.readString(payload, 'status') as 'active' | 'inactive';
        target.status = nextStatus;
        this.appendActivity(authUser.id, 'admin_user_status_changed', 'server_verified', {
          target_user_id: target.id,
          new_status: nextStatus,
          revoked_sessions: nextStatus === 'inactive' ? 1 : 0,
        });
        return this.json(200, {
          success: true,
          data: {
            id: target.id,
            email: target.email,
            role: target.role,
            status: target.status,
            revoked_sessions: nextStatus === 'inactive' ? 1 : 0,
          },
          message: 'User account status updated',
        });
      }

      if (pathname === '/api/v1/admin/security-events' && method === 'GET') {
        const eventTypeFilter = parsedUrl.searchParams.get('event_type') ?? '';
        const limit = Number(parsedUrl.searchParams.get('limit') ?? '50');
        const offset = Number(parsedUrl.searchParams.get('offset') ?? '0');

        const allServerEvents = [...this.activityByUserId.entries()]
          .flatMap(([uid, list]) =>
            list
              .filter((ev) => ev.event_source === 'server_verified')
              .map((ev) => ({
                id: ev.id,
                user_id: uid === '__anon__' ? null : uid,
                event_type: ev.event_type,
                ip_address: '127.0.0.1',
                metadata: ev.metadata,
                created_at: ev.created_at,
              })),
          )
          .filter((ev) => !eventTypeFilter || ev.event_type === eventTypeFilter);

        return this.json(200, {
          success: true,
          data: {
            events: allServerEvents.slice(offset, offset + limit),
            total: allServerEvents.length,
            limit,
            offset,
          },
          message: 'Security events retrieved successfully',
        });
      }
    }

    return this.error(404, 'NOT_FOUND', 'Route not found');
  }
}

export function renderAppAt(
  initialPath: string,
  options: { readonly initialUser?: MeResponse | null } = {},
): RenderResult {
  return render(
    <TooltipProvider>
      <AuthProvider initialUser={options.initialUser}>
        <VaultStateProvider kdfWorkerFactory={createJsdomKdfWorker}>
          <MemoryRouter initialEntries={[initialPath]}>
            <AppRoutes />
            <AppToaster />
          </MemoryRouter>
        </VaultStateProvider>
      </AuthProvider>
    </TooltipProvider>,
  );
}
