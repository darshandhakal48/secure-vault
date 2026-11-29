import { apiClient } from '../client';
import { clearCsrfCache } from '../csrf';
import type {
  ApiRequestOptions,
  ChangePasswordRequest,
  CsrfTokenResponse,
  EmptyData,
  LoginRequest,
  LoginResponse,
  MeResponse,
  RegisterRequest,
  RegisterResponse,
  RevokeSessionResponse,
  SessionListResponse,
} from '../types';

/** Authentication and revocable session APIs aligned with Phase 05 backend routes. */
export const authApi = {
  getCsrf(options?: ApiRequestOptions): Promise<CsrfTokenResponse> {
    return apiClient.get<CsrfTokenResponse>('/auth/csrf', {
      ...options,
      skipUnauthorizedCallback: true,
    });
  },

  register(payload: RegisterRequest, options?: ApiRequestOptions): Promise<RegisterResponse> {
    return apiClient.post<RegisterResponse, RegisterRequest>('/auth/register', payload, {
      ...options,
      skipUnauthorizedCallback: true,
    });
  },

  async login(payload: LoginRequest, options?: ApiRequestOptions): Promise<LoginResponse> {
    clearCsrfCache();
    const res = await apiClient.post<LoginResponse, LoginRequest>('/auth/login', payload, {
      ...options,
      skipUnauthorizedCallback: true,
    });
    // Server rotates sv_csrf cookie to bind to the newly established session jti.
    clearCsrfCache();
    return res;
  },

  async logout(options?: ApiRequestOptions): Promise<EmptyData> {
    const res = await apiClient.post<EmptyData>('/auth/logout', undefined, options);
    clearCsrfCache();
    return res;
  },

  getMe(options?: ApiRequestOptions): Promise<MeResponse> {
    return apiClient.get<MeResponse>('/auth/me', options);
  },

  listSessions(options?: ApiRequestOptions): Promise<SessionListResponse> {
    return apiClient.get<SessionListResponse>('/auth/sessions', options);
  },

  async revokeSession(
    sessionId: string,
    options?: ApiRequestOptions,
  ): Promise<RevokeSessionResponse> {
    const res = await apiClient.delete<RevokeSessionResponse>(
      `/auth/sessions/${encodeURIComponent(sessionId)}`,
      options,
    );
    if (res.is_current) {
      clearCsrfCache();
    }
    return res;
  },

  async changePassword(
    payload: ChangePasswordRequest,
    options?: ApiRequestOptions,
  ): Promise<EmptyData> {
    const res = await apiClient.post<EmptyData, ChangePasswordRequest>(
      '/auth/change-password',
      payload,
      options,
    );
    clearCsrfCache();
    return res;
  },
};
