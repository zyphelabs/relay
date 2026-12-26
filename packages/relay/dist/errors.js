export class RelayError extends Error {
    name = "RelayError";
}
export class WasmInitError extends RelayError {
    name = "WasmInitError";
}
export class MalformedEnvelope extends RelayError {
    name = "MalformedEnvelope";
}
export class DecryptFailed extends RelayError {
    name = "DecryptFailed";
}
// Error classes do not survive postMessage. Names are literals: minifiers rename classes.
const TRANSFERABLE = { WasmInitError, MalformedEnvelope, DecryptFailed, RelayError, TypeError };
/** Describe an error for another realm. Unknown errors keep no detail. */
export function toErrorData(error) {
    for (const name of Object.keys(TRANSFERABLE)) {
        if (error instanceof TRANSFERABLE[name])
            return { name, message: error.message };
    }
    return { name: "RelayError", message: "Relay worker operation failed" };
}
/** Tolerates anything, for example from a cached older worker script. */
export function fromErrorData(data) {
    if (typeof data === "object" && data.name !== undefined && Object.hasOwn(TRANSFERABLE, data.name)) {
        return new TRANSFERABLE[data.name](data.message);
    }
    return new RelayError("Relay worker operation failed");
}
