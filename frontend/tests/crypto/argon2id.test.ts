import { describe, expect, it, vi } from 'vitest';

import * as cryptoEngine from '@/lib/crypto/index.ts';
import { deriveRawKeyBytes } from '@/lib/crypto/kdf.ts';
import { processWorkerKdfRequest, type WorkerKdfResponse } from '@/lib/crypto/kdf.worker.ts';

async function expectCryptoErrorCode(
  run: () => unknown,
  expectedCode: cryptoEngine.CryptoErrorCode,
): Promise<cryptoEngine.CryptoError> {
  try {
    await run();
  } catch (err) {
    expect(cryptoEngine.isCryptoError(err)).toBe(true);
    if (cryptoEngine.isCryptoError(err)) {
      expect(err.code).toBe(expectedCode);
      return err;
    }
  }
  throw new Error(`Expected CryptoError with code ${expectedCode}, but call succeeded`);
}

describe('Argon2id key derivation and key handle lifecycle', () => {
  const fixedSalt = new Uint8Array([
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
  ]);
  const fixedSaltBase64 = cryptoEngine.encodeBase64(fixedSalt);
  const testMasterPassword = 'Test-Only-Master-Password-Vector-1!';

  it('derives deterministic 32-byte keys for identical password, salt, and approved parameters', async () => {
    const key1 = await deriveRawKeyBytes(
      testMasterPassword,
      fixedSalt,
      cryptoEngine.APPROVED_KDF_PARAMS,
    );
    const key2 = await deriveRawKeyBytes(
      testMasterPassword,
      fixedSalt,
      cryptoEngine.APPROVED_KDF_PARAMS,
    );

    expect(key1).toBeInstanceOf(Uint8Array);
    expect(key1.byteLength).toBe(cryptoEngine.DERIVED_KEY_BYTE_LENGTH);
    expect(key1).toEqual(key2);

    cryptoEngine.clearSensitiveBytes(key1);
    cryptoEngine.clearSensitiveBytes(key2);
    expect(key1.every((b) => b === 0)).toBe(true);
  });

  it('produces distinct derived keys for different salts or different passwords', async () => {
    const salt2 = new Uint8Array(fixedSalt);
    salt2[0] = (salt2[0] ?? 0) ^ 0xff;

    const kBase = await deriveRawKeyBytes(testMasterPassword, fixedSalt);
    const kDiffSalt = await deriveRawKeyBytes(testMasterPassword, salt2);
    const kDiffPwd = await deriveRawKeyBytes('Different-Test-Password-Vector-2!', fixedSalt);

    expect(kBase).not.toEqual(kDiffSalt);
    expect(kBase).not.toEqual(kDiffPwd);

    cryptoEngine.clearSensitiveBytes(kBase);
    cryptoEngine.clearSensitiveBytes(kDiffSalt);
    cryptoEngine.clearSensitiveBytes(kDiffPwd);
  });

  it('rejects invalid passwords, salt lengths, KDF algorithms, and weak KDF parameters', async () => {
    await expectCryptoErrorCode(() => deriveRawKeyBytes('', fixedSalt), 'INVALID_INPUT');
    await expectCryptoErrorCode(() => deriveRawKeyBytes('   \t\n ', fixedSalt), 'INVALID_INPUT');
    await expectCryptoErrorCode(
      () => deriveRawKeyBytes('x'.repeat(1025), fixedSalt),
      'INVALID_INPUT',
    );

    await expectCryptoErrorCode(
      () => deriveRawKeyBytes(testMasterPassword, new Uint8Array(15)),
      'INVALID_KDF_CONFIG',
    );
    await expectCryptoErrorCode(
      () => deriveRawKeyBytes(testMasterPassword, new Uint8Array(17)),
      'INVALID_KDF_CONFIG',
    );

    await expectCryptoErrorCode(
      () =>
        deriveRawKeyBytes(testMasterPassword, fixedSalt, {
          memory_kib: 1024,
          iterations: 3,
          parallelism: 1,
        }),
      'INVALID_KDF_CONFIG',
    );
    await expectCryptoErrorCode(
      () =>
        deriveRawKeyBytes(testMasterPassword, fixedSalt, {
          memory_kib: 65_536,
          iterations: 2,
          parallelism: 1,
        }),
      'INVALID_KDF_CONFIG',
    );
    await expectCryptoErrorCode(
      () =>
        deriveRawKeyBytes(testMasterPassword, fixedSalt, {
          memory_kib: 65_536,
          iterations: 3,
          parallelism: 0,
        }),
      'INVALID_KDF_CONFIG',
    );

    await expectCryptoErrorCode(
      () =>
        cryptoEngine.deriveVaultKeyHandle({
          masterPassword: testMasterPassword,
          kdfSaltBase64: fixedSaltBase64,
          kdfAlgorithm: 'pbkdf2',
        }),
      'INVALID_KDF_CONFIG',
    );
    await expectCryptoErrorCode(
      () =>
        cryptoEngine.deriveVaultKeyHandle({
          masterPassword: testMasterPassword,
          kdfSaltBase64: fixedSaltBase64,
          keyVersion: 0,
        }),
      'UNSUPPORTED_VERSION',
    );
  });

  it('encapsulates non-extractable key handles, prevents serialization leakage, and locks cleanly', async () => {
    expect('importVaultCryptoKey' in cryptoEngine).toBe(false);
    expect('deriveRawKeyBytes' in cryptoEngine).toBe(false);

    const handle = await cryptoEngine.deriveVaultKeyHandle({
      masterPassword: testMasterPassword,
      kdfSaltBase64: fixedSaltBase64,
    });

    expect(handle.isUnlocked()).toBe(true);
    expect(handle.algorithm).toBe('AES-256-GCM');
    expect(handle.keyVersion).toBe(1);
    expect(Object.keys(handle)).toEqual([
      'handleId',
      'keyVersion',
      'algorithm',
      'isUnlocked',
      'lock',
    ]);
    const json = JSON.stringify(handle);
    expect(json).not.toContain('CryptoKey');
    expect(json).not.toContain(testMasterPassword);

    const vaultId = globalThis.crypto.randomUUID();
    const itemId = globalThis.crypto.randomUUID();
    const encrypted = await cryptoEngine.encryptVaultItem({
      keyHandle: handle,
      vaultId,
      itemId,
      credential: {
        serviceName: 'Example Service',
        websiteUrl: 'https://example.com',
        username: 'user@example.com',
        password: 'ExampleCredPassword123!',
        category: 'work',
      },
    });

    handle.lock();
    expect(handle.isUnlocked()).toBe(false);

    await expectCryptoErrorCode(
      () =>
        cryptoEngine.decryptVaultItem({
          keyHandle: handle,
          vaultId,
          item: encrypted,
        }),
      'VAULT_LOCKED',
    );
  });

  it('bridges KDF worker protocol safely, transfers key buffer, terminates worker, and sanitizes errors', async () => {
    const terminated = vi.fn();

    const fakeWorker: cryptoEngine.KdfWorkerLike = {
      onmessage: null,
      onerror: null,
      postMessage(request) {
        void processWorkerKdfRequest(request, (response: WorkerKdfResponse) => {
          fakeWorker.onmessage?.({ data: response } as MessageEvent<WorkerKdfResponse>);
        });
      },
      terminate: terminated,
    };

    const handle = await cryptoEngine.deriveVaultKeyInWorker(
      {
        masterPassword: testMasterPassword,
        kdfSaltBase64: fixedSaltBase64,
        kdfParams: cryptoEngine.APPROVED_KDF_PARAMS,
      },
      () => fakeWorker,
    );

    expect(terminated).toHaveBeenCalledTimes(1);
    expect(handle.isUnlocked()).toBe(true);
    handle.lock();

    const terminatedOnError = vi.fn();
    const failingWorker: cryptoEngine.KdfWorkerLike = {
      onmessage: null,
      onerror: null,
      postMessage() {
        failingWorker.onerror?.(new Event('error') as unknown as ErrorEvent);
      },
      terminate: terminatedOnError,
    };

    const err = await expectCryptoErrorCode(
      () =>
        cryptoEngine.deriveVaultKeyInWorker(
          {
            masterPassword: testMasterPassword,
            kdfSaltBase64: fixedSaltBase64,
          },
          () => failingWorker,
        ),
      'KEY_DERIVATION_FAILED',
    );
    expect(terminatedOnError).toHaveBeenCalledTimes(1);
    expect(err.message).not.toContain(testMasterPassword);
  });

  it('rejects KDF worker invocation cleanly when global Worker is unavailable', async () => {
    await expectCryptoErrorCode(
      () =>
        cryptoEngine.deriveVaultKeyInWorker({
          masterPassword: testMasterPassword,
          kdfSaltBase64: fixedSaltBase64,
        }),
      'WEB_CRYPTO_UNAVAILABLE',
    );
  });
});
