import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { Relay, inspectEnvelope, DecryptFailed } from "../src/index.js";

const root = process.env.RELAY_FIXTURES
  ? pathToFileURL(resolve(process.env.RELAY_FIXTURES) + "/")
  : new URL("./fixtures/", import.meta.url);
const bytes = (name: string) => new Uint8Array(readFileSync(new URL(name, root)));
const decode = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

describe("ZPRE compatibility", async () => {
  const relay = await Relay.init({ context: bytes("context.bin") });
  afterAll(() => relay.destroy());
  for (const [name, formatVersion, hopCount] of [
    ["owner", 1, 0], ["employee", 1, 2], ["client_sealed", 1, 0],
    ["owner_v2", 2, 0], ["delegate_v2", 2, 1], ["employee_v2", 2, 2], ["client_sealed_v2", 2, 0],
  ] as const) {
    it(name, () => {
      const fixture = JSON.parse(readFileSync(new URL(name + ".json", root), "utf8"));
      const sk = fixture.sk ? decode(fixture.sk) : bytes("client_sk.bin");
      const { kemCiphertext, dem } = fixture.envelope;
      const ct = { kem: decode(kemCiphertext), dem: { nonce: decode(dem.nonce), ciphertext: decode(dem.ciphertext) } };
      const aad = new TextEncoder().encode(fixture.aad.vaultId + ":" + fixture.aad.documentId);
      expect(inspectEnvelope(ct.kem)).toEqual({ formatVersion, hopCount, suiteId: 1 });
      expect(relay.decrypt(sk, ct, { aad })).toEqual(decode(fixture.plaintext));
      expect(() => relay.decrypt(sk, ct, { aad: new Uint8Array() })).toThrow(DecryptFailed);
    });
  }
});
