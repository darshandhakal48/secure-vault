export type BackendErrorCode =
  | 'VALIDATION_ERROR'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'CSRF_INVALID'
  | 'ORIGIN_FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'PAYLOAD_TOO_LARGE'
  | 'REQUEST_TIMEOUT'
  | 'RATE_LIMITED'
  | 'SERVICE_UNAVAILABLE'
  | 'INTERNAL_ERROR';

export type ClientNormalizedErrorCode =
  BackendErrorCode | 'NETWORK_ERROR' | 'TIMEOUT_ERROR' | 'ABORT_ERROR' | 'INVALID_RESPONSE';

export interface ApiClientErrorInit {
  readonly status: number;
  readonly code: ClientNormalizedErrorCode;
  readonly message: string;
  readonly requestId?: string | undefined;
  readonly cause?: unknown;
}

/** Normalized API error preserving safe correlation metadata while excluding secrets or raw traces. */
export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: ClientNormalizedErrorCode;
  public readonly requestId: string | undefined;

  public constructor(init: ApiClientErrorInit) {
    super(init.message, init.cause !== undefined ? { cause: init.cause } : undefined);
    this.name = 'ApiClientError';
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId;
    Object.setPrototypeOf(this, ApiClientError.prototype);
  }

  public get isUnauthorized(): boolean {
    return this.status === 401 || this.code === 'UNAUTHORIZED';
  }

  public get isForbidden(): boolean {
    return (
      this.status === 403 ||
      this.code === 'FORBIDDEN' ||
      this.code === 'CSRF_INVALID' ||
      this.code === 'ORIGIN_FORBIDDEN'
    );
  }

  public get isNotFound(): boolean {
    return this.status === 404 || this.code === 'NOT_FOUND';
  }

  public get isConflict(): boolean {
    return this.status === 409 || this.code === 'CONFLICT';
  }

  public get isValidation(): boolean {
    return this.status === 400 || this.status === 422 || this.code === 'VALIDATION_ERROR';
  }

  public get isRateLimited(): boolean {
    return this.status === 429 || this.code === 'RATE_LIMITED';
  }

  public get isNetwork(): boolean {
    return (
      this.code === 'NETWORK_ERROR' ||
      this.code === 'TIMEOUT_ERROR' ||
      this.code === 'SERVICE_UNAVAILABLE'
    );
  }
}

export function isApiClientError(error: unknown): error is ApiClientError {
  return error instanceof ApiClientError;
}

const KNOWN_ERROR_CODES = new Set<string>([
  'VALIDATION_ERROR',
  'UNAUTHORIZED',
  'FORBIDDEN',
  'CSRF_INVALID',
  'ORIGIN_FORBIDDEN',
  'NOT_FOUND',
  'CONFLICT',
  'PAYLOAD_TOO_LARGE',
  'REQUEST_TIMEOUT',
  'RATE_LIMITED',
  'SERVICE_UNAVAILABLE',
  'INTERNAL_ERROR',
]);

export function mapHttpStatusToFallbackCode(
  status: number,
  rawCode?: string,
): ClientNormalizedErrorCode {
  if (rawCode && KNOWN_ERROR_CODES.has(rawCode)) {
    return rawCode as BackendErrorCode;
  }

  switch (status) {
    case 400:
    case 422:
      return 'VALIDATION_ERROR';
    case 401:
      return 'UNAUTHORIZED';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 408:
      return 'REQUEST_TIMEOUT';
    case 409:
      return 'CONFLICT';
    case 413:
      return 'PAYLOAD_TOO_LARGE';
    case 429:
      return 'RATE_LIMITED';
    case 503:
      return 'SERVICE_UNAVAILABLE';
    default:
      return 'INTERNAL_ERROR';
  }
}

export function normalizeApiError(error: unknown): ApiClientError {
  if (isApiClientError(error)) {
    return error;
  }

  if (error instanceof DOMException && error.name === 'AbortError') {
    return new ApiClientError({
      status: 0,
      code: 'ABORT_ERROR',
      message: 'The request was cancelled.',
      cause: error,
    });
  }

  return new ApiClientError({
    status: 0,
    code: 'NETWORK_ERROR',
    message: 'Unable to reach SecureVault API. Check your local connection and try again.',
    cause: error,
  });
}
