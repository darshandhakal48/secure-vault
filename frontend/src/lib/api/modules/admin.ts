import { apiClient } from '../client';
import type {
  AdminDashboardResponse,
  AdminSecurityEventsListResponse,
  AdminSecurityEventsQuery,
  AdminUsersListResponse,
  AdminUsersQuery,
  AdminUserStatusResponse,
  ApiRequestOptions,
  UpdateUserStatusRequest,
} from '../types';

/** Administrative governance and server-verified telemetry endpoints (`role = admin` only). */
export const adminApi = {
  getDashboard(options?: ApiRequestOptions): Promise<AdminDashboardResponse> {
    return apiClient.get<AdminDashboardResponse>('/admin/dashboard', options);
  },

  listUsers(options?: ApiRequestOptions<AdminUsersQuery>): Promise<AdminUsersListResponse> {
    return apiClient.get<AdminUsersListResponse, AdminUsersQuery>('/admin/users', options);
  },

  updateUserStatus(
    userId: string,
    payload: UpdateUserStatusRequest,
    options?: ApiRequestOptions,
  ): Promise<AdminUserStatusResponse> {
    return apiClient.patch<AdminUserStatusResponse, UpdateUserStatusRequest>(
      `/admin/users/${encodeURIComponent(userId)}/status`,
      payload,
      options,
    );
  },

  listSecurityEvents(
    options?: ApiRequestOptions<AdminSecurityEventsQuery>,
  ): Promise<AdminSecurityEventsListResponse> {
    return apiClient.get<AdminSecurityEventsListResponse, AdminSecurityEventsQuery>(
      '/admin/security-events',
      options,
    );
  },
};
