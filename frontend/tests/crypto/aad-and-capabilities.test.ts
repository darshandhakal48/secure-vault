import { describe, expect, it, vi } from 'vitest';

import {
  assertCryptoCapabilities,
  buildAadBytes,
  buildSentinelAadString,
  buildVaultItemAadString,
  checkCryptoCapabilities,
  type CryptoError,
  decodeUtf8Strict,
  decryptVaultItem,
  deriveVaultKeyHandle,
  encryptVaultItem,
  generateSaltBase64,
  isCryptoError,
} from '@/lib/crypto/index.ts';

async function expectCryptoError(action: () => unknown, code: CryptoError['code']): Promise<void> {
  try {
    await action();
  } catch (err) {
    expect(isCryptoError(err)).toBe(true);
    if (isCryptoError(err)) {
      expect(err.code).toBe(code);
      return;
    }
  }
  throw new Error(`Expected CryptoError(${code}) but succeeded`);
}

describe('AAD canonical construction, cross-context rejection, and browser capability checks', () => {
  it('constructs exact canonical AAD strings matching API_CONTRACT.md and ADR-0001', async () => {
    const userId = '550E8400-E29B-41D4-A716-446655440000';
    const vaultId = 'A1111111-2222-4333-8444-555555555555';
    const itemId = 'B2222222-3333-4444-9555-666666666666';

    const sentinelAad = buildSentinelAadString(userId);
    expect(sentinelAad).toBe('securevault:v1:sentinel:550e8400-e29b-41d4-a716-446655440000:1');
    expect(decodeUtf8Strict(buildAadBytes({ kind: 'sentinel', userId }))).toBe(sentinelAad);

    const itemAad = buildVaultItemAadString(vaultId, itemId, 1);
    expect(itemAad).toBe(
      'securevault:v1:item:a1111111-2222-4333-8444-555555555555:b2222222-3333-4444-9555-666666666666:1',
    );
    expect(
      decodeUtf8Strict(buildAadBytes({ kind: 'item', vaultId, itemId, schemaVersion: 1 })),
    ).toBe(itemAad);

    // Reject non-v4 UUID for itemId (version nibble 1 instead of 4)
    await expectCryptoError(
      () => buildVaultItemAadString(vaultId, 'b2222222-3333-1444-9555-666666666666', 1),
      'INVALID_AAD',
    );
    await expectCryptoError(() => buildSentinelAadString('not-a-uuid'), 'INVALID_AAD');
    await expectCryptoError(
      () => buildVaultItemAadString(vaultId, itemId, 2),
      'UNSUPPORTED_VERSION',
    );
  });

  it('rejects cross-item and cross-vault ciphertext transplantation', async () => {
    const keyHandle = await deriveVaultKeyHandle({
      masterPassword: 'AAD-Binding-Test-Password-1!',
      kdfSaltBase64: generateSaltBase64(),
    });

    const vault1 = globalThis.crypto.randomUUID();
    const vault2 = globalThis.crypto.randomUUID();
    const itemA = globalThis.crypto.randomUUID();
    const itemB = globalThis.crypto.randomUUID();

    const encrypted = await encryptVaultItem({
      keyHandle,
      vaultId: vault1,
      itemId: itemA,
      credential: {
        serviceName: 'Proton',
        websiteUrl: 'https://proton.me',
        username: 'user@proton.me',
        password: 'ProtonTestPassword123!',
        category: 'other',
      },
    });

    // Cross-item transplantation in the same vault fails authentication
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle,
          vaultId: vault1,
          item: { ...encrypted, id: itemB },
        }),
      'DECRYPTION_FAILED',
    );

    // Cross-vault transplantation with the same itemId fails authentication
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle,
          vaultId: vault2,
          item: encrypted,
        }),
      'DECRYPTION_FAILED',
    );

    keyHandle.lock();
  });

  it('detects supported Web Crypto / WASM capabilities and fails closed if missing', async () => {
    const okStatus = checkCryptoCapabilities();
    expect(okStatus.supported).toBe(true);
    expect(okStatus.missingCapabilities).toEqual([]);
    expect(() => assertCryptoCapabilities()).not.toThrow();

    const originalCrypto = globalThis.crypto;
    try {
      vi.stubGlobal('crypto', {
        getRandomValues: originalCrypto.getRandomValues.bind(originalCrypto),
        randomUUID: originalCrypto.randomUUID.bind(originalCrypto),
      });
      const missingSubtle = checkCryptoCapabilities();
      expect(missingSubtle.supported).toBe(false);
      expect(missingSubtle.missingCapabilities).toContain('crypto.subtle');
      await expectCryptoError(() => assertCryptoCapabilities(), 'WEB_CRYPTO_UNAVAILABLE');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
