import { describe, expect, it } from 'vitest';

import {
  aesGcmDecryptBytes,
  aesGcmEncryptBytes,
  assertVaultSentinel,
  buildAadBytes,
  type CredentialPayloadV1,
  type CryptoError,
  createVaultInitializationMaterial,
  decodeBase64Strict,
  decryptVaultItem,
  deriveVaultKeyHandle,
  encodeBase64,
  encodeUtf8,
  encryptVaultItem,
  generateSaltBase64,
  isCryptoError,
  verifyVaultSentinel,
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

describe('AES-256-GCM encryption, decryption, serialization, sentinel, and tampering', () => {
  it('roundtrips empty, unicode, and large permitted plaintexts with unique 12-byte nonces', async () => {
    const salt = generateSaltBase64();
    const keyHandle = await deriveVaultKeyHandle({
      masterPassword: 'AesGcm-Test-Master-Password-1!',
      kdfSaltBase64: salt,
    });
    const aad = encodeUtf8('securevault:v1:raw-test');

    // Empty plaintext -> valid 16-byte authentication tag
    const emptyEnc = await aesGcmEncryptBytes(keyHandle, new Uint8Array(0), aad);
    expect(emptyEnc.nonce.byteLength).toBe(12);
    expect(emptyEnc.ciphertext.byteLength).toBe(16);
    const emptyDec = await aesGcmDecryptBytes(keyHandle, emptyEnc.ciphertext, emptyEnc.nonce, aad);
    expect(emptyDec.byteLength).toBe(0);

    // Nonce uniqueness across 100 consecutive encryptions
    const nonces = new Set<string>();
    for (let i = 0; i < 100; i += 1) {
      const { nonce } = await aesGcmEncryptBytes(keyHandle, encodeUtf8(`entry-${i}`), aad);
      nonces.add(encodeBase64(nonce));
    }
    expect(nonces.size).toBe(100);

    // Unicode + large permitted Credential JSON within 16 KiB limit
    const vaultId = globalThis.crypto.randomUUID();
    const itemId = globalThis.crypto.randomUUID();
    const credential: CredentialPayloadV1 = {
      serviceName: 'Unicode Vault 🔐 日本語',
      websiteUrl: 'https://example.org/login',
      username: 'user+أحمد@example.org',
      password: 'GeneratedUnicodeTestPassword!987654321',
      category: 'finance',
      notes: 'Note '.repeat(2000),
      tags: ['unicode', 'banking', '2fa'],
    };

    const encrypted = await encryptVaultItem({
      keyHandle,
      vaultId,
      itemId,
      credential,
    });
    expect(decodeBase64Strict(encrypted.nonce).byteLength).toBe(12);
    expect(decodeBase64Strict(encrypted.ciphertext).byteLength).toBeLessThanOrEqual(16_384);

    const decrypted = await decryptVaultItem({
      keyHandle,
      vaultId,
      item: encrypted,
    });
    expect(decrypted.id).toBe(itemId);
    expect(decrypted.schemaVersion).toBe(1);
    expect(decrypted.credential).toEqual(credential);

    // Reject oversized item payload exceeding 16 KiB cap
    const oversizedCredential: CredentialPayloadV1 = {
      ...credential,
      notes: 'X'.repeat(17_000),
    };
    await expectCryptoError(
      () =>
        encryptVaultItem({
          keyHandle,
          vaultId,
          credential: oversizedCredential,
        }),
      'PAYLOAD_TOO_LARGE',
    );

    keyHandle.lock();
  });

  it('validates strict RFC 4648 Base64 and rejects malformed, truncated, or URL-safe encodings', async () => {
    const sample = new Uint8Array([0, 1, 2, 253, 254, 255]);
    const encoded = encodeBase64(sample);
    expect(decodeBase64Strict(encoded)).toEqual(sample);

    await expectCryptoError(() => decodeBase64Strict('AAAA=='), 'INVALID_SERIALIZATION');
    await expectCryptoError(() => decodeBase64Strict('AA_B'), 'INVALID_SERIALIZATION');
    await expectCryptoError(() => decodeBase64Strict('AA-B'), 'INVALID_SERIALIZATION');
    await expectCryptoError(() => decodeBase64Strict('SGVsbG8'), 'INVALID_SERIALIZATION');
    await expectCryptoError(() => decodeBase64Strict('SGVs bG8='), 'INVALID_SERIALIZATION');
    // Non-canonical trailing padding bit (`A`=0, `R`=17 -> lower 4 bits of 'R' are non-zero for `==`)
    await expectCryptoError(() => decodeBase64Strict('AR=='), 'INVALID_SERIALIZATION');
  });

  it('creates and verifies vault sentinels and fails safely on wrong Master Password or tampering', async () => {
    const userId = globalThis.crypto.randomUUID();
    const otherUserId = globalThis.crypto.randomUUID();

    const init = await createVaultInitializationMaterial({
      masterPassword: 'Sentinel-Correct-Master-Password-1!',
      userId,
    });

    expect(init.kdf_algorithm).toBe('argon2id');
    expect(init.encryption_algorithm).toBe('AES-256-GCM');
    expect(decodeBase64Strict(init.kdf_salt).byteLength).toBe(16);
    expect(decodeBase64Strict(init.verification_nonce).byteLength).toBe(12);
    expect(decodeBase64Strict(init.encrypted_sentinel).byteLength).toBe(48);

    // Correct key verifies cleanly
    expect(
      await verifyVaultSentinel({
        keyHandle: init.keyHandle,
        userId,
        encryptedSentinelBase64: init.encrypted_sentinel,
        verificationNonceBase64: init.verification_nonce,
        encryptionAlgorithm: init.encryption_algorithm,
      }),
    ).toBe(true);
    await assertVaultSentinel({
      keyHandle: init.keyHandle,
      userId,
      encryptedSentinelBase64: init.encrypted_sentinel,
      verificationNonceBase64: init.verification_nonce,
      encryptionAlgorithm: init.encryption_algorithm,
    });

    // Wrong user ID fails sentinel AAD check
    expect(
      await verifyVaultSentinel({
        keyHandle: init.keyHandle,
        userId: otherUserId,
        encryptedSentinelBase64: init.encrypted_sentinel,
        verificationNonceBase64: init.verification_nonce,
        encryptionAlgorithm: init.encryption_algorithm,
      }),
    ).toBe(false);

    // Wrong Master Password fails authentication cleanly without revealing secrets
    const wrongKey = await deriveVaultKeyHandle({
      masterPassword: 'Sentinel-Wrong-Master-Password-2!',
      kdfSaltBase64: init.kdf_salt,
      kdfParams: init.kdf_params,
    });
    expect(
      await verifyVaultSentinel({
        keyHandle: wrongKey,
        userId,
        encryptedSentinelBase64: init.encrypted_sentinel,
        verificationNonceBase64: init.verification_nonce,
        encryptionAlgorithm: init.encryption_algorithm,
      }),
    ).toBe(false);
    await expectCryptoError(
      () =>
        assertVaultSentinel({
          keyHandle: wrongKey,
          userId,
          encryptedSentinelBase64: init.encrypted_sentinel,
          verificationNonceBase64: init.verification_nonce,
          encryptionAlgorithm: init.encryption_algorithm,
        }),
      'DECRYPTION_FAILED',
    );

    // Tampered sentinel ciphertext flips authentication failure
    const tamperedSentinelBytes = decodeBase64Strict(init.encrypted_sentinel);
    tamperedSentinelBytes[0] = (tamperedSentinelBytes[0] ?? 0) ^ 0x01;
    expect(
      await verifyVaultSentinel({
        keyHandle: init.keyHandle,
        userId,
        encryptedSentinelBase64: encodeBase64(tamperedSentinelBytes),
        verificationNonceBase64: init.verification_nonce,
        encryptionAlgorithm: init.encryption_algorithm,
      }),
    ).toBe(false);

    init.keyHandle.lock();
    wrongKey.lock();
  });

  it('rejects modified ciphertext, tag, nonce, wrong key, wrong AAD, or truncated payloads', async () => {
    const salt = generateSaltBase64();
    const key1 = await deriveVaultKeyHandle({
      masterPassword: 'Tamper-Test-Master-1!',
      kdfSaltBase64: salt,
    });
    const key2 = await deriveVaultKeyHandle({
      masterPassword: 'Tamper-Test-Master-2!',
      kdfSaltBase64: salt,
    });

    const vaultId = globalThis.crypto.randomUUID();
    const itemId = globalThis.crypto.randomUUID();
    const encrypted = await encryptVaultItem({
      keyHandle: key1,
      vaultId,
      itemId,
      credential: {
        serviceName: 'GitHub',
        websiteUrl: 'https://github.com',
        username: 'alice',
        password: 'CredPassword123!',
        category: 'work',
      },
    });

    // 1. Wrong encryption key
    await expectCryptoError(
      () => decryptVaultItem({ keyHandle: key2, vaultId, item: encrypted }),
      'DECRYPTION_FAILED',
    );

    // 2. Modified ciphertext body
    const ctMod = decodeBase64Strict(encrypted.ciphertext);
    ctMod[0] = (ctMod[0] ?? 0) ^ 0x80;
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle: key1,
          vaultId,
          item: { ...encrypted, ciphertext: encodeBase64(ctMod) },
        }),
      'DECRYPTION_FAILED',
    );

    // 3. Modified authentication tag (final byte)
    const tagMod = decodeBase64Strict(encrypted.ciphertext);
    const lastIdx = tagMod.byteLength - 1;
    tagMod[lastIdx] = (tagMod[lastIdx] ?? 0) ^ 0x01;
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle: key1,
          vaultId,
          item: { ...encrypted, ciphertext: encodeBase64(tagMod) },
        }),
      'DECRYPTION_FAILED',
    );

    // 4. Modified nonce
    const nonceMod = decodeBase64Strict(encrypted.nonce);
    nonceMod[3] = (nonceMod[3] ?? 0) ^ 0x40;
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle: key1,
          vaultId,
          item: { ...encrypted, nonce: encodeBase64(nonceMod) },
        }),
      'DECRYPTION_FAILED',
    );

    // 5. Truncated ciphertext (< 16 bytes) and truncated nonce (< 12 bytes)
    const truncatedCt = decodeBase64Strict(encrypted.ciphertext).slice(0, 12);
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle: key1,
          vaultId,
          item: { ...encrypted, ciphertext: encodeBase64(truncatedCt) },
        }),
      'INVALID_CIPHERTEXT',
    );
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle: key1,
          vaultId,
          item: { ...encrypted, nonce: encodeBase64(new Uint8Array(8)) },
        }),
      'INVALID_NONCE',
    );

    // 6. Malformed decrypted JSON rejected strictly
    const malformedAad = buildAadBytes({
      kind: 'item',
      vaultId,
      itemId,
      schemaVersion: 1,
    });
    const invalidJsonEncrypted = await aesGcmEncryptBytes(
      key1,
      encodeUtf8('{"serviceName":"Ok","category":"invalid_category"}'),
      malformedAad,
    );
    await expectCryptoError(
      () =>
        decryptVaultItem({
          keyHandle: key1,
          vaultId,
          item: {
            id: itemId,
            ciphertext: encodeBase64(invalidJsonEncrypted.ciphertext),
            nonce: encodeBase64(invalidJsonEncrypted.nonce),
            schema_version: 1,
          },
        }),
      'INVALID_CREDENTIAL_PAYLOAD',
    );

    key1.lock();
    key2.lock();
  });
});
