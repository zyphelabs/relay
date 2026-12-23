export declare class RelayError extends Error {
    name: string;
}
export declare class WasmInitError extends RelayError {
    name: string;
}
export declare class MalformedEnvelope extends RelayError {
    name: string;
}
export declare class DecryptFailed extends RelayError {
    name: string;
}
declare const TRANSFERABLE: {
    WasmInitError: typeof WasmInitError;
    MalformedEnvelope: typeof MalformedEnvelope;
    DecryptFailed: typeof DecryptFailed;
    RelayError: typeof RelayError;
    TypeError: TypeErrorConstructor;
};
export interface ErrorData {
    name: keyof typeof TRANSFERABLE;
    message: string;
}
/** Describe an error for another realm. Unknown errors keep no detail. */
export declare function toErrorData(error: unknown): ErrorData;
/** Tolerates anything, for example from a cached older worker script. */
export declare function fromErrorData(data: Partial<ErrorData> | string): Error;
export {};
