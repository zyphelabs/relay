import { type EnvelopeFormat } from "./header.js";
import { type WasmModuleInput } from "./wasm/loader.js";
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
    dem: {
        nonce: Uint8Array;
        ciphertext: Uint8Array;
    };
}
export interface KeyPair {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
}
export interface AssociatedData {
    /** Supply trusted bytes on both sides. Use an empty array for no associated data. */
    aad: Uint8Array;
}
/** One synchronous handle. For large payloads in the browser use RelayWorker. */
export declare class Relay {
    private handle;
    private constructor();
    static init(options?: RelayOptions): Promise<Relay>;
    private get engine();
    /** New keys carry a suite tag by default. Use untagged keys for older ZPRE clients. */
    generateKeyPair({ tagged }?: {
        tagged?: boolean;
    }): KeyPair;
    generateReEncryptionKey(secretKey: Uint8Array, recipientPublicKey: Uint8Array): Uint8Array;
    encrypt(publicKey: Uint8Array, plaintext: Uint8Array, { aad }: AssociatedData): Envelope;
    /** The proxy needs only the KEM and rekey. It cannot verify the body. */
    reEncryptKem(kem: Uint8Array, rekey: Uint8Array): Uint8Array;
    /** Returns a new KEM and shares the original, unchanged DEM buffers. */
    reEncrypt(envelope: Envelope, rekey: Uint8Array): Envelope;
    /**
     * Throws DecryptFailed without a reason when anything does not match.
     * Arguments of the wrong type throw TypeError instead.
     */
    decrypt(secretKey: Uint8Array, { kem, dem }: Envelope, { aad }: AssociatedData): Uint8Array;
    destroy(): void;
    [Symbol.dispose](): void;
}
