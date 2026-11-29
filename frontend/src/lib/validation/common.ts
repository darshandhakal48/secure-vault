import { z } from 'zod';

/** Normalized account email validator matching backend `normalize_and_validate_email`. */
export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3, 'Email must be at least 3 characters')
  .max(254, 'Email must not exceed 254 characters')
  .email('Enter a valid email address');

/** Account Password bounds validator matching backend `validate_account_password`. */
export const accountPasswordSchema = z
  .string()
  .min(12, 'Password must be at least 12 characters')
  .max(128, 'Password must not exceed 128 characters')
  .refine((val) => val.trim().length > 0, 'Password cannot consist only of whitespace');

/** Standard canonical UUID validator. */
export const canonicalUuidSchema = z.string().uuid('Must be a valid UUID');
