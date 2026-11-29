import type { EncryptionAlgorithm, KdfAlgorithm, KdfParams } from '@/lib/crypto';
import type { ApiErrorResponse, ApiResponse, ApiSuccessResponse } from '@/types/api';

export type { ApiErrorResponse, ApiResponse, ApiSuccessResponse };

export type UserRole = 'user' | 'admin';
export type UserStatus = 'active' | 'inactive';

export interface PaginationParams {
  readonly limit?: number | undefined;
  readonly offset?: number | undefined;
}

export interface RootHealthStatus {
  readonly status: string;
  readonly service: string;
}

export interface ApiHealthStatus {
  readonly status: string;
  readonly service: string;
  readonly database: string;
}

export type EmptyData = Record<string, never>;

export interface CsrfTokenResponse {
  readonly csrfToken: string;
}

export interface RegisterRequest {
  readonly email: string;
  readonly password: string;
}

export interface RegisterResponse {
  readonly id: string;
  readonly email: string;
  readonly role: UserRole;
}

export interface LoginRequest {
  readonly email: string;
  readonly password: string;
}

export interface LoginUserDto {
  readonly id: string;
  readonly email: string;
  readonly role: UserRole;
  readonly status: UserStatus;
  readonly has_vault: boolean;
}

export interface LoginResponse {
  readonly user: LoginUserDto;
}

export interface MeResponse {
  readonly id: string;
  readonly email: string;
  readonly role: UserRole;
  readonly status: UserStatus;
  readonly has_vault: boolean;
  readonly created_at: string;
}

export interface SessionSummaryDto {
  readonly id: string;
  readonly is_current: boolean;
  readonly created_at: string;
  readonly expires_at: string;
  readonly revoked_at: string | null;
}

export interface SessionListResponse {
  readonly sessions: readonly SessionSummaryDto[];
}

export interface RevokeSessionResponse {
  readonly id: string;
  readonly is_current: boolean;
}

export interface ChangePasswordRequest {
  readonly current_password: string;
  readonly new_password: string;
}

export interface InitializeVaultRequest {
  readonly kdf_algorithm: KdfAlgorithm;
  readonly kdf_params: KdfParams;
  readonly kdf_salt: string;
  readonly encryption_algorithm: EncryptionAlgorithm;
  readonly encrypted_sentinel: string;
  readonly verification_nonce: string;
}

export interface VaultDto {
  readonly id: string;
  readonly user_id: string;
  readonly kdf_algorithm: KdfAlgorithm;
  readonly kdf_params: KdfParams;
  readonly kdf_salt: string;
  readonly encryption_algorithm: EncryptionAlgorithm;
  readonly encrypted_sentinel: string;
  readonly verification_nonce: string;
  readonly key_version: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface CreateVaultItemRequest {
  readonly id: string;
  readonly ciphertext: string;
  readonly nonce: string;
  readonly schema_version: number;
}

export interface UpdateVaultItemRequest {
  readonly ciphertext: string;
  readonly nonce: string;
  readonly schema_version: number;
}

export interface VaultItemDto {
  readonly id: string;
  readonly vault_id: string;
  readonly user_id: string;
  readonly ciphertext: string;
  readonly nonce: string;
  readonly schema_version: number;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface VaultItemsListResponse {
  readonly items: readonly VaultItemDto[];
}

export interface ReencryptItemRequest {
  readonly id: string;
  readonly ciphertext: string;
  readonly nonce: string;
  readonly schema_version: number;
}

export interface ReencryptVaultRequest {
  readonly expected_key_version: number;
  readonly kdf_algorithm: KdfAlgorithm;
  readonly kdf_params: KdfParams;
  readonly kdf_salt: string;
  readonly encrypted_sentinel: string;
  readonly verification_nonce: string;
  readonly items: readonly ReencryptItemRequest[];
}

export type ClientActivityEventType =
  'vault_unlocked' | 'vault_locked_manual' | 'vault_locked_auto';

export interface CreateActivityEventRequest {
  readonly event_type: ClientActivityEventType;
}

export interface ActivityEventDto {
  readonly id: string;
  readonly event_type: string;
  readonly event_source: 'server_verified' | 'client_reported';
  readonly metadata: Record<string, unknown>;
  readonly created_at: string;
}

export interface ActivityListResponse {
  readonly events: readonly ActivityEventDto[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
}

export interface AdminDashboardResponse {
  readonly total_users: number;
  readonly active_users: number;
  readonly inactive_users: number;
  readonly initialized_vaults: number;
  readonly total_vault_items: number;
  readonly failed_logins_24h: number;
  readonly rate_limit_events_24h: number;
}

export interface AdminUsersQuery extends PaginationParams {
  readonly search?: string | undefined;
  readonly status?: UserStatus | undefined;
}

export interface AdminUserSummaryDto {
  readonly id: string;
  readonly email: string;
  readonly role: UserRole;
  readonly status: UserStatus;
  readonly has_vault: boolean;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface AdminUsersListResponse {
  readonly users: readonly AdminUserSummaryDto[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
}

export interface AdminSecurityEventsQuery extends PaginationParams {
  readonly event_type?: string | undefined;
}

export interface AdminSecurityEventDto {
  readonly id: string;
  readonly user_id: string | null;
  readonly event_type: string;
  readonly ip_address: string | null;
  readonly metadata: Record<string, unknown>;
  readonly created_at: string;
}

export interface AdminSecurityEventsListResponse {
  readonly events: readonly AdminSecurityEventDto[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
}

export interface UpdateUserStatusRequest {
  readonly status: UserStatus;
}

export interface AdminUserStatusResponse {
  readonly id: string;
  readonly email: string;
  readonly role: UserRole;
  readonly status: UserStatus;
  readonly revoked_sessions: number;
}

export interface ApiRequestOptions<TQuery extends object = object> {
  readonly query?: TQuery | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly rootPath?: boolean | undefined;
  readonly skipUnauthorizedCallback?: boolean | undefined;
}
