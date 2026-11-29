import { apiClient } from '../client';
import { ROOT_HEALTH_PATH } from '../config';
import type { ApiHealthStatus, ApiRequestOptions, RootHealthStatus } from '../types';

/** Query verified liveness and database readiness endpoints. */
export const healthApi = {
  getRootHealth(options?: Omit<ApiRequestOptions, 'rootPath'>): Promise<RootHealthStatus> {
    return apiClient.get<RootHealthStatus>(ROOT_HEALTH_PATH, {
      ...options,
      rootPath: true,
      skipUnauthorizedCallback: true,
    });
  },

  getApiHealth(options?: ApiRequestOptions): Promise<ApiHealthStatus> {
    return apiClient.get<ApiHealthStatus>('/health', {
      ...options,
      skipUnauthorizedCallback: true,
    });
  },
};
