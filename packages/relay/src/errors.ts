export class RelayError extends Error {
  override name = "RelayError";
}
export class WasmInitError extends RelayError {
  override name = "WasmInitError";
}
export class MalformedEnvelope extends RelayError {
  override name = "MalformedEnvelope";
}
export class DecryptFailed extends RelayError {
  override name = "DecryptFailed";
}

// Error classes do not survive postMessage. Names are literals: minifiers rename classes.
const TRANSFERABLE = { WasmInitError, MalformedEnvelope, DecryptFailed, RelayError, TypeError };
export interface ErrorData {
  name: keyof typeof TRANSFERABLE;
  message: string;
}

/** Describe an error for another realm. Unknown errors keep no detail. */
export function toErrorData(error: unknown): ErrorData {
  for (const name of Object.keys(TRANSFERABLE) as ErrorData["name"][]) {
    if (error instanceof TRANSFERABLE[name]) return { name, message: error.message };
  }
  return { name: "RelayError", message: "Relay worker operation failed" };
}

/** Tolerates anything, for example from a cached older worker script. */
export function fromErrorData(data: Partial<ErrorData> | string): Error {
  if (typeof data === "object" && data.name !== undefined && Object.hasOwn(TRANSFERABLE, data.name)) {
    return new TRANSFERABLE[data.name](data.message);
  }
  return new RelayError("Relay worker operation failed");
}
