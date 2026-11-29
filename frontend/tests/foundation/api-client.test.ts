import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  activityApi,
  adminApi,
  apiClient,
  ApiClientError,
  authApi,
  clearCsrfCache,
  CSRF_HEADER_NAME,
  healthApi,
  REQUEST_ID_HEADER,
  subscribeUnauthorized,
  vaultApi,
} from '@/lib/api';

function jsonResponse(
  body: unknown,
  init: { status?: number; headers?: Record<string, string> } = {},
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json',
    ...init.headers,
  });
  return new Response(JSON.stringify(body), {
    status: init.status ?? 200,
    headers,
  });
}

describe('Shared API Client, CSRF Synchronizer, and Error Normalization', () => {
  beforeEach(() => {
    clearCsrfCache();
    Object.defineProperty(document, 'cookie', {
      writable: true,
      value: '',
    });
    localStorage.clear();
    sessionStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    clearCsrfCache();
  });

  it('rejects non-relative cross-origin URLs before issuing any network request', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    await expect(apiClient.get('https://evil.example/api/v1/vault')).rejects.toThrow(TypeError);
    await expect(apiClient.get('//evil.example/api/v1/vault')).rejects.toThrow(TypeError);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('sends same-origin credentials, canonical UUID X-Request-Id, and normalizes empty/204 responses', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === '/health') {
        return Promise.resolve(
          jsonResponse(
            {
              success: true,
              data: { status: 'ok', service: 'securevault-backend' },
              message: 'ok',
            },
            { headers: { 'x-request-id': '550e8400-e29b-41d4-a716-446655440000' } },
          ),
        );
      }
      return Promise.resolve(new Response(null, { status: 204 }));
    });

    const health = await healthApi.getRootHealth();
    expect(health.status).toBe('ok');

    const firstCall = fetchSpy.mock.calls[0];
    expect(firstCall?.[0]).toBe('/health');
    const reqInit = firstCall?.[1];
    expect(reqInit?.credentials).toBe('include');
    const reqHeaders = reqInit?.headers as Headers;
    expect(reqHeaders.get('Accept')).toBe('application/json');
    expect(reqHeaders.get(REQUEST_ID_HEADER)).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    );

    const empty = await apiClient.get<undefined>('/auth/me');
    expect(empty).toBeUndefined();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('acquires CSRF token via /auth/csrf, attaches X-CSRF-Token on mutations, and retries once on CSRF_INVALID', async () => {
    let csrfIssuanceCount = 0;
    let createAttempts = 0;

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const headers = init?.headers as Headers | undefined;

      if (url === '/api/v1/auth/csrf') {
        csrfIssuanceCount += 1;
        return Promise.resolve(
          jsonResponse({
            success: true,
            data: { csrfToken: `csrf-token-${csrfIssuanceCount}` },
            message: 'CSRF issued',
          }),
        );
      }

      if (url === '/api/v1/activity/events' && init?.method === 'POST') {
        createAttempts += 1;
        const headerVal = headers?.get(CSRF_HEADER_NAME);
        if (createAttempts === 1) {
          expect(headerVal).toBe('csrf-token-1');
          return Promise.resolve(
            jsonResponse(
              {
                success: false,
                error: { code: 'CSRF_INVALID', message: 'Invalid or missing CSRF token' },
              },
              { status: 403, headers: { 'x-request-id': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' } },
            ),
          );
        }

        expect(headerVal).toBe('csrf-token-2');
        return Promise.resolve(
          jsonResponse(
            {
              success: true,
              data: {
                id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
                event_type: 'vault_unlocked',
                event_source: 'client_reported',
                metadata: {},
                created_at: '2026-11-29T10:00:00Z',
              },
              message: 'Recorded',
            },
            { status: 201 },
          ),
        );
      }

      return Promise.resolve(new Response('Not found', { status: 404 }));
    });

    const recorded = await activityApi.recordClientEvent({ event_type: 'vault_unlocked' });
    expect(recorded.event_source).toBe('client_reported');
    expect(csrfIssuanceCount).toBe(2);
    expect(createAttempts).toBe(2);
    expect(fetchSpy).toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('normalizes VALIDATION_ERROR, UNAUTHORIZED (+ listener), RATE_LIMITED, non-JSON, and network failures', async () => {
    const unauthorizedListener = vi.fn();
    const unsubscribe = subscribeUnauthorized(unauthorizedListener);

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        {
          success: false,
          error: { code: 'VALIDATION_ERROR', message: 'Invalid limit parameter' },
        },
        { status: 400, headers: { 'x-request-id': 'cccccccc-cccc-4ccc-8ccc-cccccccccccc' } },
      ),
    );

    await expect(vaultApi.listVaultItems({ query: { limit: 0 } })).rejects.toMatchObject({
      name: 'ApiClientError',
      status: 400,
      code: 'VALIDATION_ERROR',
      message: 'Invalid limit parameter',
      requestId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      isValidation: true,
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        {
          success: false,
          error: { code: 'UNAUTHORIZED', message: 'Authentication required' },
        },
        { status: 401, headers: { 'x-request-id': 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' } },
      ),
    );

    await expect(authApi.getMe()).rejects.toMatchObject({
      code: 'UNAUTHORIZED',
      isUnauthorized: true,
    });
    expect(unauthorizedListener).toHaveBeenCalledTimes(1);
    unsubscribe();

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('<html>Gateway Error</html>', { status: 502 }),
    );
    await expect(healthApi.getApiHealth()).rejects.toMatchObject({
      status: 502,
      code: 'INVALID_RESPONSE',
    });

    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await expect(healthApi.getApiHealth()).rejects.toMatchObject({
      status: 0,
      code: 'NETWORK_ERROR',
      isNetwork: true,
    });
  });

  it('calls verified admin status patch endpoint cleanly with encoded target user ID', async () => {
    document.cookie = 'sv_csrf=cookie-csrf-value';
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse({
        success: true,
        data: {
          id: '11111111-1111-4111-8111-111111111111',
          email: 'user@example.com',
          role: 'user',
          status: 'inactive',
          revoked_sessions: 2,
        },
        message: 'Updated',
      }),
    );

    const updated = await adminApi.updateUserStatus('11111111-1111-4111-8111-111111111111', {
      status: 'inactive',
    });

    expect(updated.status).toBe('inactive');
    expect(updated.revoked_sessions).toBe(2);
    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/v1/admin/users/11111111-1111-4111-8111-111111111111/status',
      expect.objectContaining({
        method: 'PATCH',
        credentials: 'include',
      }),
    );
    const sentHeaders = fetchSpy.mock.calls[0]?.[1]?.headers as Headers;
    expect(sentHeaders.get(CSRF_HEADER_NAME)).toBe('cookie-csrf-value');
    expect(ApiClientError).toBeDefined();
  });
});
