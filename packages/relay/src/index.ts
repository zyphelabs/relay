import type { ContextHandle } from "../wasm/relay.js";
import { DecryptFailed, RelayError, WasmInitError } from "./errors.js";
import { assertEnvelopeFormat, DEFAULT_ENVELOPE_FORMAT, inspectEnvelope, type EnvelopeFormat } from "./header.js";
import { loadBindings, type WasmModuleInput } from "./wasm/loader.js";

export { DecryptFailed, MalformedEnvelope, RelayError, WasmInitError } from "./errors.js";
export { inspectKey, type SuiteKey, type KeyKind } from "./keys.js";
export { EnvelopeFormat, MAX_HOPS, inspectEnvelope } from "./header.js";
export type { WasmModuleInput } from "./wasm/loader.js";

export interface RelayOptions {
  /** Optional serialized public parameters. Omit for the built-in suite. */
  context?: Uint8Array;
  /** Controls new writes only. Readers and proxies accept both formats. */
  envelopeFormat?: EnvelopeFormat;
  /**
   * Override WASM initialization on the first call in a JS realm. The module is
   * shared, so a different value on a later call throws WasmInitError.
   */
  wasmModule?: WasmModuleInput;
}

export interface Envelope {
  kem: Uint8Array;
  dem: { nonce: Uint8Array; ciphertext: Uint8Array };
}

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface AssociatedData {
  /** Supply trusted bytes on both sides. Use an empty array for no associated data. */
  aad: Uint8Array;
}

function bytes(value: Uint8Array): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError("Expected Uint8Array");
  return value;
}

/** Report failures inside WASM under the SDK's own error type. */
function guard<T>(run: () => T): T {
  try {
    return run();
  } catch (cause) {
    throw new RelayError(cause instanceof Error ? cause.message : String(cause), { cause });
  }
}

/** One synchronous handle. For large payloads in the browser use RelayWorker. */
export class Relay {
  private constructor(private handle: ContextHandle | undefined) {}

  static async init(options: RelayOptions = {}): Promise<Relay> {
    const format = options.envelopeFormat ?? DEFAULT_ENVELOPE_FORMAT;
    assertEnvelopeFormat(format);
    if (options.context !== undefined) bytes(options.context);
    const { ContextHandle } = await loadBindings(options.wasmModule);
    try {
      return new Relay(new ContextHandle(options.context, format));
    } catch (cause) {
      throw new WasmInitError("Invalid Relay context", { cause });
    }
  }

  private get engine(): ContextHandle {
    if (!this.handle) throw new RelayError("Relay has been destroyed");
    return this.handle;
  }

  /** New keys carry a suite tag by default. Use untagged keys for older ZPRE clients. */
  generateKeyPair({ tagged = true }: { tagged?: boolean } = {}): KeyPair {
    const engine = this.engine;
    if (typeof tagged !== "boolean") throw new TypeError("Expected a boolean");
    const [secretKey, publicKey] = guard(() => engine.keygen(tagged));
    return { secretKey, publicKey };
  }

  generateReEncryptionKey(secretKey: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array {
    const engine = this.engine;
    bytes(secretKey);
    bytes(recipientPublicKey);
    return guard(() => engine.rekey(secretKey, recipientPublicKey));
  }

  encrypt(publicKey: Uint8Array, plaintext: Uint8Array, { aad }: AssociatedData): Envelope {
    const engine = this.engine;
    bytes(publicKey);
    bytes(plaintext);
    bytes(aad);
    const [kem, nonce, ciphertext] = guard(() => engine.encrypt(publicKey, plaintext, aad));
    return { kem, dem: { nonce, ciphertext } };
  }

  /** The proxy needs only the KEM and rekey. It cannot verify the body. */
  reEncryptKem(kem: Uint8Array, rekey: Uint8Array): Uint8Array {
    const engine = this.engine;
    bytes(kem);
    bytes(rekey);
    inspectEnvelope(kem);
    return guard(() => engine.reEncryptKem(kem, rekey));
  }

  /** Returns a new KEM and shares the original, unchanged DEM buffers. */
  reEncrypt(envelope: Envelope, rekey: Uint8Array): Envelope {
    return { kem: this.reEncryptKem(envelope.kem, rekey), dem: envelope.dem };
  }

  /**
   * Throws DecryptFailed without a reason when anything does not match.
   * Arguments of the wrong type throw TypeError instead.
   */
  decrypt(secretKey: Uint8Array, { kem, dem }: Envelope, { aad }: AssociatedData): Uint8Array {
    const engine = this.engine;
    const { nonce, ciphertext } = dem;
    for (const value of [secretKey, kem, nonce, ciphertext, aad]) bytes(value);
    try {
      return engine.decrypt(secretKey, kem, nonce, ciphertext, aad);
    } catch {
      throw new DecryptFailed("Decryption failed");
    }
  }

  destroy(): void {
    this.handle?.free();
    this.handle = undefined;
  }

  [Symbol.dispose](): void {
    this.destroy();
  }
}
