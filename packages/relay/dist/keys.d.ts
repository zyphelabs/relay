export type KeyKind = "secret" | "public" | "rekey";
export interface SuiteKey {
    readonly suiteId: number;
    readonly kind: KeyKind;
}
export declare function tagged(key: Uint8Array): boolean;
/** Inspect routing metadata only. Key material is validated by WASM at use. */
export declare function inspectKey(key: Uint8Array): SuiteKey;
