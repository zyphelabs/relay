import { DecryptFailed, RelayError, WasmInitError } from "./errors.js";
import { assertEnvelopeFormat, DEFAULT_ENVELOPE_FORMAT } from "./header.js";
import { loadBindings } from "./wasm/loader.js";
export * from "./errors.js";
export { inspectKey } from "./keys.js";
export { EnvelopeFormat, MAX_HOPS, inspectEnvelope } from "./header.js";
function bytes(value) {
    if (!(value instanceof Uint8Array))
        throw new TypeError("Expected Uint8Array");
    return value;
}
/** One synchronous handle. For large payloads in the browser use RelayWorker. */
export class Relay {
    handle;
    constructor(handle) {
        this.handle = handle;
    }
    static async init(options = {}) {
        const format = options.envelopeFormat ?? DEFAULT_ENVELOPE_FORMAT;
        assertEnvelopeFormat(format);
        if (options.context !== undefined)
            bytes(options.context);
        const { ContextHandle } = await loadBindings(options.wasmModule);
        try {
            return new Relay(new ContextHandle(options.context, format));
        }
        catch (cause) {
            throw new WasmInitError("Invalid Relay context", { cause });
        }
    }
    get engine() {
        if (!this.handle)
            throw new RelayError("Relay has been destroyed");
        return this.handle;
    }
    /** New keys carry a suite tag by default. Use untagged keys for older ZPRE clients. */
    generateKeyPair({ tagged = true } = {}) {
        const [secretKey, publicKey] = this.engine.keygen(tagged);
        return { secretKey, publicKey };
    }
    generateReEncryptionKey(secretKey, recipientPublicKey) {
        return this.engine.rekey(bytes(secretKey), bytes(recipientPublicKey));
    }
    encrypt(publicKey, plaintext, { aad }) {
        const [kem, nonce, ciphertext] = this.engine.encrypt(bytes(publicKey), bytes(plaintext), bytes(aad));
        return { kem, dem: { nonce, ciphertext } };
    }
    /** The proxy needs only the KEM and rekey. It cannot verify the body. */
    reEncryptKem(kem, rekey) {
        return this.engine.reEncryptKem(bytes(kem), bytes(rekey));
    }
    /** Returns a new KEM and shares the original, unchanged DEM buffers. */
    reEncrypt(envelope, rekey) {
        return { kem: this.reEncryptKem(envelope.kem, rekey), dem: envelope.dem };
    }
    decrypt(secretKey, { kem, dem }, { aad }) {
        const engine = this.engine;
        try {
            return engine.decrypt(bytes(secretKey), bytes(kem), bytes(dem.nonce), bytes(dem.ciphertext), bytes(aad));
        }
        catch {
            throw new DecryptFailed("Decryption failed");
        }
    }
    destroy() {
        this.handle?.free();
        this.handle = undefined;
    }
    [Symbol.dispose]() {
        this.destroy();
    }
}
