import { apiClient } from '../client';
import type {
  ActivityEventDto,
  ActivityListResponse,
  ApiRequestOptions,
  CreateActivityEventRequest,
  PaginationParams,
} from '../types';

/** Personal Activity History and allowlisted client-reported telemetry (`GET/POST /api/v1/activity*`). */
export const activityApi = {
  listActivity(options?: ApiRequestOptions<PaginationParams>): Promise<ActivityListResponse> {
    return apiClient.get<ActivityListResponse, PaginationParams>('/activity', options);
  },

  recordClientEvent(
    payload: CreateActivityEventRequest,
    options?: ApiRequestOptions,
  ): Promise<ActivityEventDto> {
    return apiClient.post<ActivityEventDto, CreateActivityEventRequest>(
      '/activity/events',
      payload,
      options,
    );
  },
};
