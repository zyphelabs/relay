/* tslint:disable */
/* eslint-disable */

export class ContextHandle {
    free(): void;
    [Symbol.dispose](): void;
    decrypt(sk: Uint8Array, kem: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array;
    encrypt(pk: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Array<any>;
    keygen(tagged: boolean): Array<any>;
    constructor(context: Uint8Array | null | undefined, format: number);
    reEncryptKem(kem: Uint8Array, rk: Uint8Array): Uint8Array;
    rekey(sk: Uint8Array, pk: Uint8Array): Uint8Array;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_contexthandle_free: (a: number, b: number) => void;
    readonly contexthandle_decrypt: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number) => [number, number, number];
    readonly contexthandle_encrypt: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number];
    readonly contexthandle_keygen: (a: number, b: number) => [number, number, number];
    readonly contexthandle_new: (a: number, b: number, c: number) => [number, number, number];
    readonly contexthandle_reEncryptKem: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly contexthandle_rekey: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
