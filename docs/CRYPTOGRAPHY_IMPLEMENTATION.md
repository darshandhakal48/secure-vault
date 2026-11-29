# SecureVault — Client-Side Cryptography Implementation

**Phase:** 06 — Client-Side Cryptography Engine  
**Location:** `frontend/src/lib/crypto/` (`tests/crypto/`)  
**Dependencies Added:** `hash-wasm@4.13.0`, `@zxcvbn-ts/core@4.3.0`, `@zxcvbn-ts/language-common@4.2.0`, `@zxcvbn-ts/language-en@4.1.2`, `vitest@5.1.2`, `@vitest/coverage-v8@5.1.2`

---

## 1. Cryptographic Architecture

SecureVault enforces zero-knowledge vault confidentiality exclusively inside the browser runtime (`frontend/src/lib/crypto/`), keeping Master Passwords, derived `CryptoKey` objects, and plaintext Credential payloads completely isolated from the backend, PostgreSQL, cookies, `localStorage`, and `sessionStorage`.

| Module | Responsibility |
|---|---|
| `config.ts` | Canonical constants matching `SECURITY_ARCHITECTURE.md`, `API_CONTRACT.md`, `DATABASE_SCHEMA.md`, and ADR-0001. |
| `types.ts` | Strict TypeScript domain interfaces (`VaultKeyHandle`, `AadContext`, `CredentialPayloadV1`, `EncryptedVaultItemPayload`, `VaultInitializationMaterial`). |
| `errors.ts` | Non-sensitive discriminated `CryptoError` class and `isCryptoError` guard. |
| `validation.ts` | Capability probes (`Web Crypto`, `getRandomValues`, `randomUUID`, `WebAssembly`), UUID/UUIDv4 validation, KDF parameter bounds, byte lengths, and runtime Credential schema checks. |
| `serialization.ts` | Strict RFC 4648 standard Base64 encoder/decoder, fatal UTF-8 text codec, and wire payload validation. |
| `aad.ts` | Deterministic canonical UTF-8 AAD builders for sentinel and vault items. |
| `key-management.ts` | Private `WeakMap<VaultKeyHandle, CryptoKey>` registry encapsulating non-extractable AES-256-GCM keys, handle locking, and buffer clearing helpers. |
| `kdf.ts` | CSPRNG salt generation, `hash-wasm` Argon2id derivation (`deriveRawKeyBytes`), and non-extractable key handle creation (`deriveVaultKeyHandle`). |
| `kdf.worker.ts` & `kdf-worker-client.ts` | Dedicated Vite module Web Worker wrapper offloading Argon2id derivation off the main thread, transferring raw key bytes via `Transferable`, importing a non-extractable `CryptoKey` on the main thread, and immediately calling `worker.terminate()`. |
| `encryption.ts` & `decryption.ts` | Web Crypto `AES-256-GCM` authenticated encryption/decryption, sentinel creation & verification, and Vault Item envelope handling. |
| `password-generator.ts` | Zero-modulo-bias CSPRNG password generator (`randomUnbiasedInt` rejection sampling). |
| `security-health.ts` | Offline `@zxcvbn-ts` strength evaluation and transient in-memory Weak/Short/Reused classification. |
| `index.ts` | Public barrel intentionally excluding raw key import and `CryptoKey` unwrap helpers. |

---

## 2. Argon2id Configuration & Salt Representation

- **Algorithm**: `argon2id` (`hash-wasm@4.13.0` `outputType: 'binary'`).
- **Approved Parameters (`APPROVED_KDF_PARAMS`)**:
  - `memory_kib`: `65536` (`64 MiB`)
  - `iterations`: `3`
  - `parallelism`: `1`
  - Derived output length: `32` bytes (`256` bits)
- **Runtime Downgrade & DoS Protection (`assertValidKdfParams`)**: Rejects non-integers, `memory_kib < 65536` or `> 524288`, `iterations < 3` or `> 20`, and `parallelism < 1` or `> 4`.
- **Salt**: Generated per vault (and refreshed on Master Password change) via `crypto.getRandomValues(new Uint8Array(16))`, encoded as strict RFC 4648 standard Base64 (`kdf_salt`, `16` bytes matching `vaults.kdf_salt`).

---

## 3. Key Derivation Process & Key Lifecycle

1. `assertValidMasterPassword` enforces non-empty UTF-8 strings (`1..=1024` bytes, non-whitespace-only) without logging or trimming valid edge whitespace.
2. `deriveRawKeyBytes` encodes the Master Password into transient UTF-8 bytes, executes `hash-wasm` `argon2id` (`65536 / 3 / 1`), and clears the UTF-8 password buffer in `finally`.
3. `deriveVaultKeyInWorker` executes Argon2id inside `kdf.worker.ts`, transfers `ArrayBuffer` ownership across the worker boundary (`[transferable.buffer]`, detaching the worker copy), and terminates the worker immediately once complete.
4. `importVaultCryptoKey` imports the `32`-byte key into Web Crypto as a **non-extractable** `CryptoKey` (`{ name: 'AES-GCM', length: 256 }`, `extractable = false`, usages `['encrypt', 'decrypt']`) and immediately fills transient buffers with zeros (`clearSensitiveBytes`).
5. **Private `WeakMap` Registry**: The `CryptoKey` is stored exclusively inside a module-private `WeakMap` keyed by an opaque frozen `VaultKeyHandle` (`{ handleId, keyVersion, algorithm, isUnlocked, lock }`). Neither `Object.keys`, `JSON.stringify`, nor React DevTools can enumerate key material or raw bytes.
6. Calling `handle.lock()` deletes the handle entry from the `WeakMap`; subsequent operations reject immediately with `CryptoError('VAULT_LOCKED')`.

---

## 4. AES-256-GCM, Nonce Generation & AAD Construction

- **Cipher**: Web Crypto `crypto.subtle.encrypt` / `crypto.subtle.decrypt` with `{ name: 'AES-GCM', tagLength: 128 }` (256-bit key, 16-byte authentication tag). Zero custom AES or unauthenticated fallbacks exist.
- **Nonce Generation (`generateNonceBytes`)**: Every encryption generates a fresh `12`-byte (`96`-bit) nonce via `crypto.getRandomValues(new Uint8Array(12))`. Decryption validates `nonce.byteLength === 12` (`INVALID_NONCE`) prior to invoking Web Crypto.
- **Canonical AAD (`aad.ts`)**:
  - **Sentinel**: UTF-8 bytes of `"securevault:v1:sentinel:{user_id}:1"` ([API_CONTRACT.md](file:///d:/Projects/securevault/docs/API_CONTRACT.md) §4).
  - **Vault Item**: UTF-8 bytes of `"securevault:v1:item:{vault_id}:{item_id}:{schema_version}"` (`schema_version = 1`, `item_id` client-generated UUIDv4 per [ADR-0001](file:///d:/Projects/securevault/docs/decisions/0001-client-generated-item-ids-for-aad.md)).
- **Verification Sentinel**: Generates `32` CSPRNG bytes, encrypts into `48` bytes (`32B + 16B` tag; DB bounds `16..=256B`), and authenticates decryption output length (`32` bytes). Wrong Master Passwords or tampered sentinels fail authentication uniformly without disclosing individual metadata clues.

---

## 5. Serialization & Payload Bounds

- **Strict RFC 4648 Standard Base64 (`serialization.ts`)**: Rejects URL-safe `-`/`_`, whitespace, missing `=` padding, misplaced `=`, and non-canonical trailing padding bits.
- **Fatal UTF-8 Decoding**: `TextDecoder('utf-8', { fatal: true })` rejects malformed decrypted byte sequences (`INVALID_SERIALIZATION`).
- **Ciphertext Bounds**: Vault Item payloads enforce `16..=16,384` bytes (`16 KiB` limit returning `PAYLOAD_TOO_LARGE` when exceeded).

---

## 6. Headless Password Generator & Local Security Health

- **Password Generator (`password-generator.ts`)**: Generates `8..=128`-character passwords (default `16`, all 4 classes) using `randomUnbiasedInt(upperBound)` rejection sampling (`maxValid = Math.floor(0x1_0000_0000 / upperBound) * upperBound`), eliminating modulo bias and avoiding `Math.random()`.
- **Local Security Health (`security-health.ts`)**: Uses offline `@zxcvbn-ts/core` + `language-common` + `language-en` to detect `Weak` (`score < 3`), `Short` (`length < 12`), and `Reused` (`2+` matching passwords via an ephemeral cleared `Map<string, string[]>`), returning no plaintext passwords in findings.

---

## 7. Error Handling, Browser Compatibility & Memory Limitations

- **Error Model (`CryptoError`)**: Exposes typed non-sensitive error codes (`INVALID_INPUT`, `INVALID_KDF_CONFIG`, `KEY_DERIVATION_FAILED`, `WEB_CRYPTO_UNAVAILABLE`, `VAULT_LOCKED`, `ENCRYPTION_FAILED`, `DECRYPTION_FAILED`, `INVALID_NONCE`, `INVALID_CIPHERTEXT`, `INVALID_AAD`, `INVALID_CREDENTIAL_PAYLOAD`, `UNSUPPORTED_VERSION`, `INVALID_SERIALIZATION`, `PAYLOAD_TOO_LARGE`). Authentication failures collapse uniformly to `DECRYPTION_FAILED`.
- **Browser Capability Verification (`checkCryptoCapabilities`)**: Verifies `crypto`, `crypto.getRandomValues`, `crypto.randomUUID`, `crypto.subtle.{importKey, encrypt, decrypt}`, and `WebAssembly.instantiate`, failing closed with `WEB_CRYPTO_UNAVAILABLE` if any primitive is absent.
- **Documented Memory & Runtime Limitations**:
  1. JavaScript/V8 strings (`masterPassword`, `JSON.stringify` outputs) are immutable and managed by garbage collection; `.fill(0)` applies only to mutable `Uint8Array` views and cannot guarantee physical RAM erasure across V8 heaps or WebAssembly linear memory.
  2. Client-side encryption does not defeat active browser XSS, malicious extensions, or host memory inspection while the vault is unlocked.
  3. Phase 06 unit tests run under Vitest `environment: 'node'` (Node `v24.21.0` Web Crypto + WASM) with worker transport mocked for `deriveVaultKeyInWorker`; end-to-end live Chromium Web Worker execution is verified in Phase 10 Playwright tests.

---

## 8. Test Coverage & Verification (`frontend/tests/crypto/`)

Executed via `pnpm test:coverage` (`vitest run --coverage`):

- `tests/crypto/argon2id.test.ts` (6 tests): determinism, salt/password uniqueness, parameter/input rejections, non-extractable handle encapsulation + lock enforcement, worker transfer protocol + termination + error sanitization, unavailable `Worker` fail-closed check.
- `tests/crypto/aes-gcm-and-tamper.test.ts` (4 tests): empty/Unicode/large roundtrips, `16 KiB` cap rejection, `100` unique nonces, strict Base64 negative cases, sentinel creation/wrong password/wrong `userId`/tamper failures, ciphertext/tag/nonce/wrong-key/truncated/malformed-JSON tamper rejections.
- `tests/crypto/aad-and-capabilities.test.ts` (3 tests): canonical sentinel & item AAD format, UUIDv4 enforcement, cross-item and cross-vault transplantation failures, capability probe fail-closed check.
- `tests/crypto/generator-and-health.test.ts` (3 tests): rejection sampling bias verification, character-class guarantees and bounds, offline `@zxcvbn-ts` scoring and `Weak`/`Short`/`Reused` classification without leaking plaintext passwords.
- **Total**: **4 test files, 16 tests passed (0 failed)**; V8 statement coverage across `src/lib/crypto/` is **87.02%** (`86.74%` lines, `94.02%` functions, producing `frontend/coverage/lcov.info`).

