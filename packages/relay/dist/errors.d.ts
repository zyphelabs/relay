export declare class RelayError extends Error {
}
export declare class WasmInitError extends RelayError {
}
export declare class MalformedEnvelope extends RelayError {
}
export declare class DecryptFailed extends RelayError {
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
export declare function fromErrorData({ name, message }: ErrorData): Error;
export {};
