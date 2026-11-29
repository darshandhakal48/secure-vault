import { APPROVED_KDF_PARAMS, DEFAULT_VAULT_KEY_VERSION, KDF_ALGORITHM } from './config.ts';
import { CryptoError } from './errors.ts';
import type { DeriveVaultKeyParams } from './kdf.ts';
import type { WorkerKdfRequest, WorkerKdfResponse } from './kdf.worker.ts';
import { clearSensitiveBytes, importVaultCryptoKey } from './key-management.ts';
import { decodeBase64Strict } from './serialization.ts';
import type { VaultKeyHandle } from './types.ts';
import {
  assertCryptoCapabilities,
  assertValidKdfAlgorithm,
  assertValidKdfParams,
  assertValidKeyVersion,
  assertValidMasterPassword,
  assertValidSaltBytes,
} from './validation.ts';

/** Minimal Worker abstraction enabling both browser Vite module Workers and isolated tests. */
export interface KdfWorkerLike {
  onmessage: ((event: MessageEvent<WorkerKdfResponse>) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
  postMessage: (message: WorkerKdfRequest) => void;
  terminate: () => void;
}

export type KdfWorkerFactory = () => KdfWorkerLike;

function createBrowserKdfWorker(): KdfWorkerLike {
  if (typeof globalThis.Worker !== 'function') {
    throw new CryptoError(
      'WEB_CRYPTO_UNAVAILABLE',
      'Web Worker execution is unavailable in this environment',
    );
  }
  return new globalThis.Worker(new URL('./kdf.worker.ts', import.meta.url), {
    type: 'module',
  });
}

/**
 * Derive an unlocked [`VaultKeyHandle`] inside a dedicated Web Worker (`kdf.worker.ts`),
 * transferring the raw key buffer cleanly and terminating the ephemeral worker immediately
 * once imported into a non-extractable `CryptoKey`.
 */
export async function deriveVaultKeyInWorker(
  params: DeriveVaultKeyParams,
  workerFactory: KdfWorkerFactory = createBrowserKdfWorker,
): Promise<VaultKeyHandle> {
  assertCryptoCapabilities();
  assertValidMasterPassword(params.masterPassword);
  assertValidKdfAlgorithm(params.kdfAlgorithm ?? KDF_ALGORITHM);
  const validParams = assertValidKdfParams(params.kdfParams ?? APPROVED_KDF_PARAMS);
  const validVersion = assertValidKeyVersion(params.keyVersion ?? DEFAULT_VAULT_KEY_VERSION);
  assertValidSaltBytes(decodeBase64Strict(params.kdfSaltBase64, 'kdf_salt'));

  const requestId = globalThis.crypto.randomUUID();
  const worker = workerFactory();

  const rawBuffer = await new Promise<ArrayBuffer>((resolve, reject) => {
    let settled = false;

    const finishError = (err: CryptoError) => {
      if (settled) {
        return;
      }
      settled = true;
      worker.terminate();
      reject(err);
    };

    worker.onmessage = (event: MessageEvent<WorkerKdfResponse>) => {
      const payload = event.data;
      if (payload === null || typeof payload !== 'object' || payload.requestId !== requestId) {
        return;
      }
      if (payload.ok) {
        settled = true;
        worker.terminate();
        resolve(payload.rawKeyBuffer);
      } else {
        finishError(new CryptoError(payload.errorCode, payload.errorMessage));
      }
    };

    worker.onerror = () => {
      finishError(new CryptoError('KEY_DERIVATION_FAILED', 'Web Worker Argon2id execution failed'));
    };

    worker.postMessage({
      requestId,
      masterPassword: params.masterPassword,
      kdfSaltBase64: params.kdfSaltBase64,
      kdfParams: validParams,
    });
  });

  const rawView = new Uint8Array(rawBuffer);
  try {
    return await importVaultCryptoKey(rawView, validVersion);
  } finally {
    clearSensitiveBytes(rawView);
  }
}
