import { apiClient } from '../client';
import type {
  ApiRequestOptions,
  CreateVaultItemRequest,
  EmptyData,
  InitializeVaultRequest,
  PaginationParams,
  ReencryptVaultRequest,
  UpdateVaultItemRequest,
  VaultDto,
  VaultItemDto,
  VaultItemsListResponse,
} from '../types';

/** Zero-knowledge encrypted vault APIs matching Phase 07 `/api/v1/vault*` endpoints. */
export const vaultApi = {
  initializeVault(payload: InitializeVaultRequest, options?: ApiRequestOptions): Promise<VaultDto> {
    return apiClient.post<VaultDto, InitializeVaultRequest>('/vault', payload, options);
  },

  getVault(options?: ApiRequestOptions): Promise<VaultDto> {
    return apiClient.get<VaultDto>('/vault', options);
  },

  listVaultItems(options?: ApiRequestOptions<PaginationParams>): Promise<VaultItemsListResponse> {
    return apiClient.get<VaultItemsListResponse, PaginationParams>('/vault/items', options);
  },

  createVaultItem(
    payload: CreateVaultItemRequest,
    options?: ApiRequestOptions,
  ): Promise<VaultItemDto> {
    return apiClient.post<VaultItemDto, CreateVaultItemRequest>('/vault/items', payload, options);
  },

  getVaultItem(itemId: string, options?: ApiRequestOptions): Promise<VaultItemDto> {
    return apiClient.get<VaultItemDto>(`/vault/items/${encodeURIComponent(itemId)}`, options);
  },

  updateVaultItem(
    itemId: string,
    payload: UpdateVaultItemRequest,
    options?: ApiRequestOptions,
  ): Promise<VaultItemDto> {
    return apiClient.put<VaultItemDto, UpdateVaultItemRequest>(
      `/vault/items/${encodeURIComponent(itemId)}`,
      payload,
      options,
    );
  },

  deleteVaultItem(itemId: string, options?: ApiRequestOptions): Promise<EmptyData> {
    return apiClient.delete<EmptyData>(`/vault/items/${encodeURIComponent(itemId)}`, options);
  },

  reencryptVault(payload: ReencryptVaultRequest, options?: ApiRequestOptions): Promise<VaultDto> {
    return apiClient.put<VaultDto, ReencryptVaultRequest>('/vault/re-encrypt', payload, options);
  },
};
