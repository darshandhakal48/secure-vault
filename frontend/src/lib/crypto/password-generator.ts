import {
  DEFAULT_GENERATED_PASSWORD_LENGTH,
  MAX_GENERATED_PASSWORD_LENGTH,
  MIN_GENERATED_PASSWORD_LENGTH,
} from './config.ts';
import { CryptoError } from './errors.ts';
import type { GeneratedPasswordResult, PasswordGeneratorOptions } from './types.ts';
import { assertCryptoCapabilities } from './validation.ts';

const CHARSETS = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/',
} as const;

const UINT32_RANGE = 0x1_0000_0000;

/**
 * Draw a cryptographically uniform integer in `[0, upperBound)` using `crypto.getRandomValues`
 * and strict rejection sampling (`SECURITY_ARCHITECTURE.md` §3, zero modulo bias).
 */
export function randomUnbiasedInt(upperBound: number): number {
  assertCryptoCapabilities();
  if (!Number.isSafeInteger(upperBound) || upperBound < 1 || upperBound > UINT32_RANGE) {
    throw new CryptoError(
      'INVALID_INPUT',
      `upperBound must be an integer between 1 and ${UINT32_RANGE}`,
    );
  }

  if (upperBound === 1) {
    return 0;
  }

  const maxValid = Math.floor(UINT32_RANGE / upperBound) * upperBound;
  const word = new Uint32Array(1);

  while (true) {
    globalThis.crypto.getRandomValues(word);
    const candidate = word[0];
    if (candidate !== undefined && candidate < maxValid) {
      return candidate % upperBound;
    }
  }
}

/** Generate a cryptographically random password using rejection sampling and CSPRNG shuffling. */
export function generatePassword(options: PasswordGeneratorOptions = {}): GeneratedPasswordResult {
  assertCryptoCapabilities();
  const length = options.length ?? DEFAULT_GENERATED_PASSWORD_LENGTH;

  if (
    !Number.isSafeInteger(length) ||
    length < MIN_GENERATED_PASSWORD_LENGTH ||
    length > MAX_GENERATED_PASSWORD_LENGTH
  ) {
    throw new CryptoError(
      'INVALID_INPUT',
      `Password length must be an integer between ${MIN_GENERATED_PASSWORD_LENGTH} and ${MAX_GENERATED_PASSWORD_LENGTH}`,
    );
  }

  const useUpper = options.uppercase ?? true;
  const useLower = options.lowercase ?? true;
  const useNumbers = options.numbers ?? true;
  const useSymbols = options.symbols ?? true;

  const activePools: string[] = [];
  if (useUpper) activePools.push(CHARSETS.uppercase);
  if (useLower) activePools.push(CHARSETS.lowercase);
  if (useNumbers) activePools.push(CHARSETS.numbers);
  if (useSymbols) activePools.push(CHARSETS.symbols);

  if (activePools.length === 0) {
    throw new CryptoError('INVALID_INPUT', 'At least one character class must be enabled');
  }
  if (length < activePools.length) {
    throw new CryptoError(
      'INVALID_INPUT',
      `Password length (${length}) must be at least the number of enabled character classes (${activePools.length})`,
    );
  }

  const combinedCharset = activePools.join('');
  const chars: string[] = [];

  for (const pool of activePools) {
    const ch = pool.charAt(randomUnbiasedInt(pool.length));
    chars.push(ch);
  }

  while (chars.length < length) {
    chars.push(combinedCharset.charAt(randomUnbiasedInt(combinedCharset.length)));
  }

  // Fisher-Yates shuffle with unbiased CSPRNG indices
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomUnbiasedInt(i + 1);
    const current = chars[i];
    const picked = chars[j];
    if (current !== undefined && picked !== undefined) {
      chars[i] = picked;
      chars[j] = current;
    }
  }

  return {
    password: chars.join(''),
    length,
    charsetSize: combinedCharset.length,
  };
}
