/** Standard backend success envelope aligned with `docs/API_CONTRACT.md`. */
export interface ApiSuccessResponse<T> {
  success: true;
  data: T;
  message: string;
}

/** Standard backend error envelope aligned with `docs/API_CONTRACT.md`. */
export interface ApiErrorResponse {
  success: false;
  error: {
    code: string;
    message: string;
  };
}

/** Union representing any JSON response from the SecureVault API. */
export type ApiResponse<T> = ApiSuccessResponse<T> | ApiErrorResponse;

