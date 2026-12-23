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
export type Request = {
    [K in keyof Calls]: {
        id: number;
        method: K;
        args: Parameters<Calls[K]>;
    };
}[keyof Calls];
/** Browser-only, single-suite worker. Requests execute serially on one WASM context. */
export declare class RelayWorker {
    private readonly worker;
    private readonly pending;
    private nextId;
    private closed;
    private constructor();
    static init({ worker, ...options }?: RelayWorkerOptions): Promise<RelayWorker>;
    private call;
    generateKeyPair(options?: {
        tagged?: boolean;
    }): Promise<import("./index.js").KeyPair>;
    generateReEncryptionKey(sk: Uint8Array, pk: Uint8Array): Promise<Uint8Array<ArrayBufferLike>>;
    encrypt(pk: Uint8Array, body: Uint8Array, options: AssociatedData): Promise<Envelope>;
    decrypt(sk: Uint8Array, envelope: Envelope, options: AssociatedData): Promise<Uint8Array<ArrayBufferLike>>;
    reEncryptKem(kem: Uint8Array, rekey: Uint8Array): Promise<Uint8Array<ArrayBufferLike>>;
    reEncrypt(envelope: Envelope, rekey: Uint8Array): Promise<Envelope>;
    destroy(): void;
    [Symbol.dispose](): void;
}
export {};
