import { fromErrorData, RelayError } from "./errors.js";
/** Browser-only, single-suite worker. Requests execute serially on one WASM context. */
export class RelayWorker {
    worker = new Worker(new URL("./worker-runtime.js", import.meta.url), { type: "module" });
    pending = new Map();
    nextId = 0;
    closed = false;
    constructor() {
        this.worker.onerror = this.worker.onmessageerror = () => this.destroy();
        this.worker.onmessage = ({ data: { id, result, error } }) => {
            const call = this.pending.get(id);
            this.pending.delete(id);
            if (error)
                call?.reject(fromErrorData(error));
            else
                call?.resolve(result);
        };
    }
    static async init(options = {}) {
        const client = new RelayWorker();
        try {
            await client.call("init", options);
            return client;
        }
        catch (error) {
            client.destroy();
            throw error;
        }
    }
    call(method, ...args) {
        return new Promise((resolve, reject) => {
            if (this.closed)
                throw new RelayError("crypto worker unavailable");
            const id = this.nextId++;
            // Transfer only a private copy. Never detach or wipe a caller's buffer.
            const transfer = [];
            const sensitive = method === "generateReEncryptionKey" || method === "decrypt" ? 0
                : method === "encrypt" || method === "reEncryptKem" ? 1 : undefined;
            if (sensitive !== undefined) {
                const input = args[sensitive];
                if (!(input instanceof Uint8Array))
                    throw new TypeError("Expected Uint8Array");
                const copy = new Uint8Array(input);
                args[sensitive] = copy;
                transfer.push(copy.buffer);
            }
            this.worker.postMessage({ id, method, args }, transfer);
            this.pending.set(id, { resolve: value => resolve(value), reject });
        });
    }
    generateKeyPair(options) {
        return this.call("generateKeyPair", options);
    }
    generateReEncryptionKey(sk, pk) {
        return this.call("generateReEncryptionKey", sk, pk);
    }
    encrypt(pk, body, options) {
        return this.call("encrypt", pk, body, options);
    }
    decrypt(sk, envelope, options) {
        return this.call("decrypt", sk, envelope, options);
    }
    reEncryptKem(kem, rekey) {
        return this.call("reEncryptKem", kem, rekey);
    }
    async reEncrypt(envelope, rekey) {
        return { kem: await this.reEncryptKem(envelope.kem, rekey), dem: envelope.dem };
    }
    destroy() {
        this.closed = true;
        this.worker.terminate();
        for (const call of this.pending.values())
            call.reject(new RelayError("crypto worker closed"));
        this.pending.clear();
    }
    [Symbol.dispose]() {
        this.destroy();
    }
}
