import { describe, expect, it } from "vitest";
import { inspectEnvelope, MalformedEnvelope, Relay } from "../src/index.js";

describe("routing metadata", () => {
  for (const formatVersion of [1, 2]) {
    it("reads a little-endian suite id from a subarray, V" + formatVersion, () => {
      const storage = Uint8Array.of(0, 0x5a, 0x50, formatVersion, 2, 1, 2, 3, 0x84, 0x99);
      expect(inspectEnvelope(storage.subarray(1))).toEqual({ formatVersion, hopCount: 2, suiteId: 0x84030201 });
    });
  }

  for (const [name, bytes] of [
    ["short input", [90, 80, 2, 0, 1, 0, 0]],
    ["bad magic", [91, 80, 2, 0, 1, 0, 0, 0]],
    ["format zero", [90, 80, 0, 0, 1, 0, 0, 0]],
    ["unknown format", [90, 80, 3, 0, 1, 0, 0, 0]],
    ["extra hop", [90, 80, 2, 3, 1, 0, 0, 0]],
    ["invalid hop", [90, 80, 1, 255, 1, 0, 0, 0]],
  ] as const) {
    it("rejects " + name, () => {
      expect(() => inspectEnvelope(Uint8Array.from(bytes))).toThrow(MalformedEnvelope);
    });
  }

  it("rejects invalid formats before WASM byte conversion", async () => {
    await expect(Relay.init({ envelopeFormat: 258 as 2 })).rejects.toThrow(MalformedEnvelope);
  });
});
