import type { AssociatedData, Envelope, Relay, RelayOptions } from "./index.js";
type WorkerOptions = Pick<RelayOptions, "context" | "envelopeFormat">;
type Calls = Pick<Relay, "generateKeyPair" | "generateReEncryptionKey" | "encrypt" | "decrypt" | "reEncryptKem"> & {
    init(options: WorkerOptions): void;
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
    static init(options?: WorkerOptions): Promise<RelayWorker>;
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
