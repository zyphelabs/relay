import { MalformedEnvelope } from "./errors.js";

// Same header as src/keys.rs. The inner ZPRE archive identifies the key kind.
const PREFIX = Uint8Array.of(0x5a, 0x50, 0x4b, 1);
const HEADER = 8;
const ARCHIVE = Uint8Array.of(0x5a, 0x50, 0x52, 0x45, 1);
export type KeyKind = "secret" | "public" | "rekey";
export interface SuiteKey {
  readonly suiteId: number;
  readonly kind: KeyKind;
}

export function tagged(key: Uint8Array): boolean {
  return key[0] === PREFIX[0] && key[1] === PREFIX[1] && key[2] === PREFIX[2];
}

/** Inspect routing metadata only. Key material is validated by WASM at use. */
export function inspectKey(key: Uint8Array): SuiteKey {
  const role = key[HEADER + 5];
  const kind = role === 2 ? "secret" : role === 3 ? "public" : role === 4 ? "rekey" : undefined;
  if (!tagged(key) || key[3] !== 1 || key.length <= HEADER + 6 || !kind ||
      !ARCHIVE.every((b, i) => key[HEADER + i] === b)) {
    throw new MalformedEnvelope("invalid suite key header");
  }
  return { suiteId: new DataView(key.buffer, key.byteOffset, key.byteLength).getUint32(4, true), kind };
}
