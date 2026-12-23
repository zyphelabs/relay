import { DecryptFailed, RelayError, WasmInitError } from "./errors.js";
import { assertEnvelopeFormat, DEFAULT_ENVELOPE_FORMAT, inspectEnvelope } from "./header.js";
import { loadBindings } from "./wasm/loader.js";
export { DecryptFailed, MalformedEnvelope, RelayError, WasmInitError } from "./errors.js";
export { inspectKey } from "./keys.js";
export { EnvelopeFormat, MAX_HOPS, inspectEnvelope } from "./header.js";
function bytes(value) {
    if (!(value instanceof Uint8Array))
        throw new TypeError("Expected Uint8Array");
    return value;
}
/** Report failures inside WASM under the SDK's own error type. */
function guard(run) {
    try {
        return run();
    }
    catch (cause) {
        throw new RelayError(cause instanceof Error ? cause.message : String(cause), { cause });
    }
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
        const engine = this.engine;
        if (typeof tagged !== "boolean")
            throw new TypeError("Expected a boolean");
        const [secretKey, publicKey] = guard(() => engine.keygen(tagged));
        return { secretKey, publicKey };
    }
    generateReEncryptionKey(secretKey, recipientPublicKey) {
        const engine = this.engine;
        bytes(secretKey);
        bytes(recipientPublicKey);
        return guard(() => engine.rekey(secretKey, recipientPublicKey));
    }
    encrypt(publicKey, plaintext, { aad }) {
        const engine = this.engine;
        bytes(publicKey);
        bytes(plaintext);
        bytes(aad);
        const [kem, nonce, ciphertext] = guard(() => engine.encrypt(publicKey, plaintext, aad));
        return { kem, dem: { nonce, ciphertext } };
    }
    /** The proxy needs only the KEM and rekey. It cannot verify the body. */
    reEncryptKem(kem, rekey) {
        const engine = this.engine;
        bytes(kem);
        bytes(rekey);
        inspectEnvelope(kem);
        return guard(() => engine.reEncryptKem(kem, rekey));
    }
    /** Returns a new KEM and shares the original, unchanged DEM buffers. */
    reEncrypt(envelope, rekey) {
        return { kem: this.reEncryptKem(envelope.kem, rekey), dem: envelope.dem };
    }
    /**
     * Throws DecryptFailed without a reason when anything does not match.
     * Arguments of the wrong type throw TypeError instead.
     */
    decrypt(secretKey, { kem, dem }, { aad }) {
        const engine = this.engine;
        const { nonce, ciphertext } = dem;
        for (const value of [secretKey, kem, nonce, ciphertext, aad])
            bytes(value);
        try {
            return engine.decrypt(secretKey, kem, nonce, ciphertext, aad);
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
