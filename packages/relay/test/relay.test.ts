import { describe, expect, it } from "vitest";
import { DecryptFailed, inspectEnvelope, inspectKey, Relay, WasmInitError } from "../src/index.js";

const options = { aad: Uint8Array.of(0, 255, 0x80) };
const body = Uint8Array.of(1, 2, 0, 4);

describe("Relay", () => {
  for (const envelopeFormat of [1, 2] as const) {
    it("delegates twice without changing the body, format " + envelopeFormat, async () => {
      using owner = await Relay.init({ envelopeFormat });
      using proxy = await Relay.init();
      const a = owner.generateKeyPair();
      const b = proxy.generateKeyPair({ tagged: false });
      const c = proxy.generateKeyPair();
      const ab = owner.generateReEncryptionKey(a.secretKey, b.publicKey);
      const bc = proxy.generateReEncryptionKey(b.secretKey, c.publicKey);
      expect(inspectKey(ab)).toEqual({ suiteId: 1, kind: "rekey" });
      const ct = owner.encrypt(a.publicKey, body, options);
      const first = proxy.reEncrypt(ct, ab);
      const second = proxy.reEncrypt(first, bc);
      expect(second.dem).toBe(ct.dem);
      for (const [hopCount, envelope, key] of [[0,ct,a], [1,first,b], [2,second,c]] as const) {
        expect(inspectEnvelope(envelope.kem)).toEqual({ formatVersion: envelopeFormat, hopCount, suiteId: 1 });
        expect(proxy.decrypt(key.secretKey, envelope, options)).toEqual(body);
      }
      expect(() => proxy.decrypt(a.secretKey, first, options)).toThrow(DecryptFailed);
      expect(() => proxy.reEncrypt(second, ab)).toThrow();
      expect(() => proxy.reEncrypt(ct, a.publicKey)).toThrow();
      ab[4] = 2;
      expect(() => proxy.reEncrypt(ct, ab)).toThrow();
    });
  }

  it("binds the body, nonce, format and AAD and fails closed on malformed input", async () => {
    using relay = await Relay.init();
    const { publicKey, secretKey } = relay.generateKeyPair();
    const ct = relay.encrypt(publicKey, body, options);
    expect(inspectEnvelope(ct.kem).formatVersion).toBe(2);
    for (const bytes of [ct.dem.ciphertext, ct.dem.nonce, ct.kem.subarray(2, 3), ct.kem.subarray(4, 5), options.aad]) {
      bytes[0] = bytes[0]! ^ 3;
      expect(() => relay.decrypt(secretKey, ct, options)).toThrow(DecryptFailed);
      bytes[0] = bytes[0]! ^ 3;
    }
    expect(relay.decrypt(secretKey, ct, options)).toEqual(body);
    expect(() => relay.encrypt(publicKey, body, { aad: "wrong" as unknown as Uint8Array })).toThrow(TypeError);
    const empty = new Uint8Array();
    expect(relay.decrypt(secretKey, relay.encrypt(publicKey, empty, { aad: empty }), { aad: empty })).toEqual(empty);
  });

  it("rejects foreign contexts and frees handles independently", async () => {
    await expect(Relay.init({ context: Uint8Array.of(42) })).rejects.toThrow(WasmInitError);
    const relay = await Relay.init();
    relay.destroy();
    relay.destroy();
    expect(() => relay.generateKeyPair()).toThrow(/destroyed/);
  });
});
