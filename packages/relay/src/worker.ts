import { fromErrorData, RelayError } from "./errors.js";
import type { AssociatedData, Envelope, Relay, RelayOptions } from "./index.js";

export interface RelayWorkerOptions extends RelayOptions {
  /**
   * A new worker running `@zyphelabs/relay/worker-runtime`, for bundlers that do not
   * rewrite worker URLs. RelayWorker takes ownership and terminates it on destroy().
   */
  worker?: Worker;
}
type Calls = Pick<Relay, "generateKeyPair" | "generateReEncryptionKey" | "encrypt" | "decrypt" | "reEncryptKem"> & {
  init(options: RelayOptions): void;
};
export type Request = { [K in keyof Calls]: { id: number; method: K; args: Parameters<Calls[K]> } }[keyof Calls];

/** Browser-only, single-suite worker. Requests execute serially on one WASM context. */
export class RelayWorker {
  private readonly pending = new Map<number, { resolve(value: unknown): void; reject(error: Error): void }>();
  private nextId = 0;
  private closed = false;

  private constructor(private readonly worker: Worker) {
    this.worker.onerror = this.worker.onmessageerror = () => this.destroy();
    this.worker.onmessage = ({ data: { id, result, error } }) => {
      const call = this.pending.get(id);
      this.pending.delete(id);
      if (error) call?.reject(fromErrorData(error));
      else call?.resolve(result);
    };
  }

  static async init({ worker, ...options }: RelayWorkerOptions = {}) {
    // Keep this expression literal: Vite recognizes it and bundles the runtime.
    const client = new RelayWorker(worker ?? new Worker(new URL("./worker-runtime.js", import.meta.url), { type: "module" }));
    try {
      const { wasmModule } = options;
      if (typeof wasmModule === "string" || wasmModule instanceof URL) {
        // URL objects cannot be cloned, and the worker would resolve a relative URL
        // against its own script. Request resolves it against the page.
        options.wasmModule = new Request(wasmModule).url;
      }
      await client.call("init", options);
      return client;
    } catch (error) {
      client.destroy();
      throw error;
    }
  }

  private call<K extends keyof Calls>(method: K, ...args: Parameters<Calls[K]>): Promise<ReturnType<Calls[K]>> {
    return new Promise((resolve, reject) => {
      if (this.closed) throw new RelayError("crypto worker unavailable");
      const id = this.nextId++;
      // Transfer only a private copy. Never detach or wipe a caller's buffer.
      const transfer: ArrayBuffer[] = [];
      const sensitive = method === "generateReEncryptionKey" || method === "decrypt" ? 0
        : method === "encrypt" || method === "reEncryptKem" ? 1 : undefined;
      if (sensitive !== undefined) {
        const input = args[sensitive];
        if (!(input instanceof Uint8Array)) throw new TypeError("Expected Uint8Array");
        const copy = new Uint8Array(input);
        args[sensitive] = copy;
        transfer.push(copy.buffer);
      }
      this.worker.postMessage({ id, method, args }, transfer);
      this.pending.set(id, { resolve: value => resolve(value as ReturnType<Calls[K]>), reject });
    });
  }

  generateKeyPair(options?: { tagged?: boolean }) {
    return this.call("generateKeyPair", options);
  }

  generateReEncryptionKey(sk: Uint8Array, pk: Uint8Array) {
    return this.call("generateReEncryptionKey", sk, pk);
  }

  encrypt(pk: Uint8Array, body: Uint8Array, options: AssociatedData) {
    return this.call("encrypt", pk, body, options);
  }

  decrypt(sk: Uint8Array, envelope: Envelope, options: AssociatedData) {
    return this.call("decrypt", sk, envelope, options);
  }

  reEncryptKem(kem: Uint8Array, rekey: Uint8Array) {
    return this.call("reEncryptKem", kem, rekey);
  }

  async reEncrypt(envelope: Envelope, rekey: Uint8Array): Promise<Envelope> {
    return { kem: await this.reEncryptKem(envelope.kem, rekey), dem: envelope.dem };
  }

  destroy(): void {
    this.closed = true;
    this.worker.terminate();
    for (const call of this.pending.values()) call.reject(new RelayError("crypto worker closed"));
    this.pending.clear();
  }

  [Symbol.dispose](): void {
    this.destroy();
  }
}
