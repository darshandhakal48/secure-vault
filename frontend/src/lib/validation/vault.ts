import { z } from 'zod';

import {
  CREDENTIAL_CATEGORIES,
  MASTER_PASSWORD_MAX_BYTES,
  MASTER_PASSWORD_MIN_BYTES,
  type CredentialCategory,
} from '@/lib/crypto';

import { accountPasswordSchema, emailSchema } from './common';

const utf8ByteLength = (val: string): number => new TextEncoder().encode(val).byteLength;

export const NEW_MASTER_PASSWORD_MIN_LENGTH = 12;

export const loginFormSchema = z.object({
  email: emailSchema,
  password: z
    .string()
    .min(1, 'Account Password is required')
    .max(128, 'Account Password must not exceed 128 characters'),
});

export type LoginFormValues = z.infer<typeof loginFormSchema>;

export const registerFormSchema = z
  .object({
    email: emailSchema,
    password: accountPasswordSchema,
    confirmPassword: z.string().min(1, 'Confirm your Account Password'),
  })
  .refine((vals) => vals.password === vals.confirmPassword, {
    path: ['confirmPassword'],
    message: 'Account Passwords do not match',
  });

export type RegisterFormValues = z.infer<typeof registerFormSchema>;

export const unlockMasterPasswordSchema = z.object({
  masterPassword: z
    .string()
    .refine((v) => v.trim().length > 0, 'Master Password is required')
    .refine((v) => {
      const bytes = utf8ByteLength(v);
      return bytes >= MASTER_PASSWORD_MIN_BYTES && bytes <= MASTER_PASSWORD_MAX_BYTES;
    }, `Master Password must be between ${MASTER_PASSWORD_MIN_BYTES} and ${MASTER_PASSWORD_MAX_BYTES} UTF-8 bytes`),
});

export type UnlockMasterPasswordValues = z.infer<typeof unlockMasterPasswordSchema>;

export const newMasterPasswordSchema = z
  .string()
  .min(
    NEW_MASTER_PASSWORD_MIN_LENGTH,
    `Master Password must be at least ${NEW_MASTER_PASSWORD_MIN_LENGTH} characters`,
  )
  .refine((v) => v.trim().length > 0, 'Master Password cannot consist only of whitespace')
  .refine(
    (v) => utf8ByteLength(v) <= MASTER_PASSWORD_MAX_BYTES,
    `Master Password must not exceed ${MASTER_PASSWORD_MAX_BYTES} UTF-8 bytes`,
  );

export const vaultInitFormSchema = z
  .object({
    masterPassword: newMasterPasswordSchema,
    confirmMasterPassword: z.string().min(1, 'Confirm your Master Password'),
    acknowledgeNoRecovery: z.boolean().refine((v) => v === true, {
      message: 'Confirm that you understand Master Passwords cannot be recovered',
    }),
  })
  .refine((vals) => vals.masterPassword === vals.confirmMasterPassword, {
    path: ['confirmMasterPassword'],
    message: 'Master Passwords do not match',
  });

export type VaultInitFormValues = z.infer<typeof vaultInitFormSchema>;

export const changeAccountPasswordFormSchema = z
  .object({
    currentPassword: z
      .string()
      .min(1, 'Current Account Password is required')
      .max(128, 'Password must not exceed 128 characters'),
    newPassword: accountPasswordSchema,
    confirmNewPassword: z.string().min(1, 'Confirm your new Account Password'),
  })
  .refine((vals) => vals.newPassword !== vals.currentPassword, {
    path: ['newPassword'],
    message: 'New Account Password must differ from your current Account Password',
  })
  .refine((vals) => vals.newPassword === vals.confirmNewPassword, {
    path: ['confirmNewPassword'],
    message: 'New Account Passwords do not match',
  });

export type ChangeAccountPasswordFormValues = z.infer<typeof changeAccountPasswordFormSchema>;

export const changeMasterPasswordFormSchema = z
  .object({
    currentMasterPassword: z
      .string()
      .refine((v) => v.trim().length > 0, 'Current Master Password is required')
      .refine(
        (v) => utf8ByteLength(v) <= MASTER_PASSWORD_MAX_BYTES,
        `Master Password must not exceed ${MASTER_PASSWORD_MAX_BYTES} UTF-8 bytes`,
      ),
    newMasterPassword: newMasterPasswordSchema,
    confirmNewMasterPassword: z.string().min(1, 'Confirm your new Master Password'),
  })
  .refine((vals) => vals.newMasterPassword !== vals.currentMasterPassword, {
    path: ['newMasterPassword'],
    message: 'New Master Password must differ from your current Master Password',
  })
  .refine((vals) => vals.newMasterPassword === vals.confirmNewMasterPassword, {
    path: ['confirmNewMasterPassword'],
    message: 'New Master Passwords do not match',
  });

export type ChangeMasterPasswordFormValues = z.infer<typeof changeMasterPasswordFormSchema>;

export const credentialFormSchema = z.object({
  serviceName: z
    .string()
    .trim()
    .min(1, 'Service name is required')
    .max(120, 'Service name must not exceed 120 characters'),
  websiteUrl: z
    .string()
    .trim()
    .max(500, 'Website URL must not exceed 500 characters')
    .refine((value) => {
      if (!value) return true;
      try {
        const parsed = new URL(value);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
      } catch {
        return false;
      }
    }, 'Enter a valid http:// or https:// URL, or leave blank'),
  username: z.string().max(256, 'Username must not exceed 256 characters'),
  password: z.string().max(1024, 'Password must not exceed 1024 characters'),
  category: z.enum(CREDENTIAL_CATEGORIES),
  tagsInput: z.string().max(300, 'Tags input is too long'),
  notes: z.string().max(8000, 'Notes must not exceed 8000 characters'),
});

export type CredentialFormValues = z.infer<typeof credentialFormSchema>;

export function parseTagsInput(tagsInput: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const part of tagsInput.split(',')) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }
  return result;
}

export function formatCategoryLabel(category: CredentialCategory): string {
  switch (category) {
    case 'social':
      return 'Social';
    case 'work':
      return 'Work';
    case 'finance':
      return 'Finance';
    case 'shopping':
      return 'Shopping';
    case 'other':
      return 'Other';
  }
}
