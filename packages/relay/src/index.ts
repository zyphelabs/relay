import type { ContextHandle } from "../wasm/relay.js";
import { DecryptFailed, RelayError, WasmInitError } from "./errors.js";
import { assertEnvelopeFormat, DEFAULT_ENVELOPE_FORMAT, type EnvelopeFormat } from "./header.js";
import { loadBindings, type WasmModuleInput } from "./wasm/loader.js";

export * from "./errors.js";
export { inspectKey, type SuiteKey, type KeyKind } from "./keys.js";
export { EnvelopeFormat, MAX_HOPS, inspectEnvelope } from "./header.js";
export type { WasmModuleInput } from "./wasm/loader.js";

export interface RelayOptions {
  /** Optional serialized public parameters. Omit for the built-in suite. */
  context?: Uint8Array;
  /** Controls new writes only. Readers and proxies accept both formats. */
  envelopeFormat?: EnvelopeFormat;
  /** Override WASM initialization on the first call in a JS realm. */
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
    const [secretKey, publicKey] = this.engine.keygen(tagged);
    return { secretKey, publicKey };
  }

  generateReEncryptionKey(secretKey: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array {
    return this.engine.rekey(bytes(secretKey), bytes(recipientPublicKey));
  }

  encrypt(publicKey: Uint8Array, plaintext: Uint8Array, { aad }: AssociatedData): Envelope {
    const [kem, nonce, ciphertext] = this.engine.encrypt(bytes(publicKey), bytes(plaintext), bytes(aad));
    return { kem, dem: { nonce, ciphertext } };
  }

  /** The proxy needs only the KEM and rekey. It cannot verify the body. */
  reEncryptKem(kem: Uint8Array, rekey: Uint8Array): Uint8Array {
    return this.engine.reEncryptKem(bytes(kem), bytes(rekey));
  }

  /** Returns a new KEM and shares the original, unchanged DEM buffers. */
  reEncrypt(envelope: Envelope, rekey: Uint8Array): Envelope {
    return { kem: this.reEncryptKem(envelope.kem, rekey), dem: envelope.dem };
  }

  decrypt(secretKey: Uint8Array, { kem, dem }: Envelope, { aad }: AssociatedData): Uint8Array {
    const engine = this.engine;
    try {
      return engine.decrypt(bytes(secretKey), bytes(kem), bytes(dem.nonce), bytes(dem.ciphertext), bytes(aad));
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
