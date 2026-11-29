import {
  buildSameOriginApiUrl,
  createClientRequestId,
  CSRF_HEADER_NAME,
  DEFAULT_REQUEST_TIMEOUT_MS,
  REQUEST_ID_HEADER,
} from './config';
import { clearCsrfCache, resolveCsrfToken, setCachedCsrfToken } from './csrf';
import { ApiClientError, mapHttpStatusToFallbackCode } from './errors';
import type { ApiRequestOptions, ApiResponse, CsrfTokenResponse } from './types';

type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

type UnauthorizedListener = () => void;

const unauthorizedListeners = new Set<UnauthorizedListener>();

/** Register a global callback invoked when any authenticated request returns `401 UNAUTHORIZED`. */
export function subscribeUnauthorized(listener: UnauthorizedListener): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

function notifyUnauthorized(): void {
  for (const listener of unauthorizedListeners) {
    listener();
  }
}

function isMutatingMethod(method: HttpMethod): boolean {
  return method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
}

function buildQueryString(query?: object): string {
  if (!query) {
    return '';
  }

  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null) {
      continue;
    }
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      params.append(key, String(value));
    }
  }
  const serialized = params.toString();
  return serialized ? `?${serialized}` : '';
}

function createRequestSignal(
  externalSignal?: AbortSignal,
  timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
): { signal: AbortSignal; didTimeout: () => boolean; cleanup: () => void } {
  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = (): void => {
    controller.abort(externalSignal?.reason);
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason);
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const timerId =
    timeoutMs > 0
      ? globalThis.setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : undefined;

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      if (timerId !== undefined) {
        globalThis.clearTimeout(timerId);
      }
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    },
  };
}

async function parseJsonSafe(
  response: Response,
): Promise<{ kind: 'empty' } | { kind: 'json'; payload: unknown } | { kind: 'invalid' }> {
  if (response.status === 204 || response.status === 205) {
    return { kind: 'empty' };
  }

  const text = await response.text();
  if (!text.trim()) {
    return { kind: 'empty' };
  }

  try {
    const parsed: unknown = JSON.parse(text);
    return { kind: 'json', payload: parsed };
  } catch {
    return { kind: 'invalid' };
  }
}

function isApiEnvelope(value: unknown): value is ApiResponse<unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    'success' in value &&
    typeof value.success === 'boolean'
  );
}

async function fetchCsrfFromServer(signal?: AbortSignal): Promise<string> {
  const data = await executeRequest<CsrfTokenResponse>('GET', '/auth/csrf', undefined, {
    signal,
    skipUnauthorizedCallback: true,
  });
  if (!data?.csrfToken || typeof data.csrfToken !== 'string') {
    throw new ApiClientError({
      status: 500,
      code: 'INVALID_RESPONSE',
      message: 'CSRF token response was malformed.',
    });
  }
  setCachedCsrfToken(data.csrfToken);
  return data.csrfToken;
}

async function executeRequest<TResponse, TQuery extends object = object>(
  method: HttpMethod,
  path: string,
  body?: unknown,
  options?: ApiRequestOptions<TQuery>,
  retriedCsrf = false,
): Promise<TResponse> {
  const url = `${buildSameOriginApiUrl(path, options?.rootPath)}${buildQueryString(options?.query)}`;
  const clientRequestId = createClientRequestId();
  const headers = new Headers({
    Accept: 'application/json',
    [REQUEST_ID_HEADER]: clientRequestId,
  });

  if (body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }

  if (isMutatingMethod(method)) {
    const csrfToken = await resolveCsrfToken(
      () => fetchCsrfFromServer(options?.signal),
      retriedCsrf,
    );
    headers.set(CSRF_HEADER_NAME, csrfToken);
  }

  const { signal, didTimeout, cleanup } = createRequestSignal(options?.signal, options?.timeoutMs);

  let response: Response;
  try {
    response = await fetch(url, {
      method,
      credentials: 'include',
      headers,
      body: body !== undefined ? JSON.stringify(body) : null,
      signal,
    });
  } catch (error) {
    cleanup();
    if (didTimeout()) {
      throw new ApiClientError({
        status: 408,
        code: 'TIMEOUT_ERROR',
        message: 'The request timed out before SecureVault responded.',
        requestId: clientRequestId,
        cause: error,
      });
    }
    if (options?.signal?.aborted) {
      throw new ApiClientError({
        status: 0,
        code: 'ABORT_ERROR',
        message: 'The request was cancelled.',
        requestId: clientRequestId,
        cause: error,
      });
    }
    throw new ApiClientError({
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach SecureVault API. Verify the backend service is running.',
      requestId: clientRequestId,
      cause: error,
    });
  }

  cleanup();

  const responseRequestId = response.headers.get('x-request-id') ?? clientRequestId;
  const parsed = await parseJsonSafe(response);

  if (parsed.kind === 'invalid') {
    throw new ApiClientError({
      status: response.status,
      code: 'INVALID_RESPONSE',
      message: 'Received a non-JSON response from the server.',
      requestId: responseRequestId,
    });
  }

  if (parsed.kind === 'empty') {
    if (!response.ok) {
      if (response.status === 401 && !options?.skipUnauthorizedCallback) {
        notifyUnauthorized();
      }
      throw new ApiClientError({
        status: response.status,
        code: mapHttpStatusToFallbackCode(response.status),
        message: 'The server returned an empty error response.',
        requestId: responseRequestId,
      });
    }
    return undefined as TResponse;
  }

  if (!isApiEnvelope(parsed.payload)) {
    throw new ApiClientError({
      status: response.status,
      code: 'INVALID_RESPONSE',
      message: 'Server response did not match the SecureVault API envelope.',
      requestId: responseRequestId,
    });
  }

  if (!response.ok || parsed.payload.success === false) {
    const errBody = parsed.payload.success === false ? parsed.payload.error : undefined;
    const code = mapHttpStatusToFallbackCode(response.status, errBody?.code);
    const message = errBody?.message || 'Request could not be completed.';

    if (code === 'CSRF_INVALID' && isMutatingMethod(method) && !retriedCsrf) {
      clearCsrfCache();
      return executeRequest<TResponse, TQuery>(method, path, body, options, true);
    }

    if (
      (response.status === 401 || code === 'UNAUTHORIZED') &&
      !options?.skipUnauthorizedCallback
    ) {
      notifyUnauthorized();
    }

    throw new ApiClientError({
      status: response.status,
      code,
      message,
      requestId: responseRequestId,
    });
  }

  return parsed.payload.data as TResponse;
}

/** Shared same-origin typed HTTP client enforcing HttpOnly cookies, X-Request-Id, and CSRF double-submit. */
export const apiClient = {
  get<TResponse, TQuery extends object = object>(
    path: string,
    options?: ApiRequestOptions<TQuery>,
  ): Promise<TResponse> {
    return executeRequest<TResponse, TQuery>('GET', path, undefined, options);
  },

  post<TResponse, TBody = unknown, TQuery extends object = object>(
    path: string,
    body?: TBody,
    options?: ApiRequestOptions<TQuery>,
  ): Promise<TResponse> {
    return executeRequest<TResponse, TQuery>('POST', path, body, options);
  },

  put<TResponse, TBody = unknown, TQuery extends object = object>(
    path: string,
    body?: TBody,
    options?: ApiRequestOptions<TQuery>,
  ): Promise<TResponse> {
    return executeRequest<TResponse, TQuery>('PUT', path, body, options);
  },

  patch<TResponse, TBody = unknown, TQuery extends object = object>(
    path: string,
    body?: TBody,
    options?: ApiRequestOptions<TQuery>,
  ): Promise<TResponse> {
    return executeRequest<TResponse, TQuery>('PATCH', path, body, options);
  },

  delete<TResponse, TQuery extends object = object>(
    path: string,
    options?: ApiRequestOptions<TQuery>,
  ): Promise<TResponse> {
    return executeRequest<TResponse, TQuery>('DELETE', path, undefined, options);
  },

  refreshCsrfToken(signal?: AbortSignal): Promise<string> {
    return resolveCsrfToken(() => fetchCsrfFromServer(signal), true);
  },
};
