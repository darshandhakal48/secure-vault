import { CryptoError, isCryptoError } from './errors.ts';
import { deriveRawKeyBytes } from './kdf.ts';
import { decodeBase64Strict } from './serialization.ts';
import type { KdfParams } from './types.ts';
import { assertValidKdfParams } from './validation.ts';

export interface WorkerKdfRequest {
  readonly requestId: string;
  readonly masterPassword: string;
  readonly kdfSaltBase64: string;
  readonly kdfParams: KdfParams;
}

export type WorkerKdfResponse =
  | {
      readonly requestId: string;
      readonly ok: true;
      readonly rawKeyBuffer: ArrayBuffer;
    }
  | {
      readonly requestId: string;
      readonly ok: false;
      readonly errorCode: CryptoError['code'];
      readonly errorMessage: string;
    };

interface DedicatedWorkerScopeBridge {
  addEventListener: (
    type: 'message',
    listener: (event: MessageEvent<WorkerKdfRequest>) => void,
  ) => void;
  postMessage: (message: WorkerKdfResponse, transfer?: Transferable[]) => void;
}

/** Handle a KDF worker request and transfer derived buffer back without retaining extra copies. */
export async function processWorkerKdfRequest(
  request: WorkerKdfRequest,
  postResponse: (message: WorkerKdfResponse, transfer?: Transferable[]) => void,
): Promise<void> {
  try {
    const saltBytes = decodeBase64Strict(request.kdfSaltBase64, 'kdf_salt');
    const validParams = assertValidKdfParams(request.kdfParams);
    const derived = await deriveRawKeyBytes(request.masterPassword, saltBytes, validParams);

    const transferable = new Uint8Array(derived.byteLength);
    transferable.set(derived);
    derived.fill(0);

    postResponse(
      {
        requestId: request.requestId,
        ok: true,
        rawKeyBuffer: transferable.buffer,
      },
      [transferable.buffer],
    );
  } catch (err) {
    const normalized = isCryptoError(err)
      ? err
      : new CryptoError('KEY_DERIVATION_FAILED', 'Worker key derivation failed');
    postResponse({
      requestId: request.requestId,
      ok: false,
      errorCode: normalized.code,
      errorMessage: normalized.message,
    });
  }
}

if (
  typeof globalThis.addEventListener === 'function' &&
  typeof (globalThis as unknown as Record<string, unknown>)['document'] === 'undefined'
) {
  const scope = globalThis as unknown as DedicatedWorkerScopeBridge;
  scope.addEventListener('message', (event: MessageEvent<WorkerKdfRequest>) => {
    void processWorkerKdfRequest(event.data, (msg, transfer) => {
      scope.postMessage(msg, transfer);
    });
  });
}
