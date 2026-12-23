export class RelayError extends Error {}
export class WasmInitError extends RelayError {}
export class MalformedEnvelope extends RelayError {}
export class DecryptFailed extends RelayError {}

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

export function fromErrorData({ name, message }: ErrorData): Error {
  return new TRANSFERABLE[name](message);
}
