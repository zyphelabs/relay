import { describe, expect, it } from "vitest";
import {
  DecryptFailed, inspectEnvelope, inspectKey, MalformedEnvelope, Relay, RelayError, WasmInitError,
} from "../src/index.js";
import { fromErrorData, toErrorData } from "../src/errors.js";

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

describe("errors", () => {
  it("reports WASM failures as RelayError and misuse as TypeError", async () => {
    using relay = await Relay.init();
    const { publicKey, secretKey } = relay.generateKeyPair();
    const ct = relay.encrypt(publicKey, body, options);
    const junk = new Uint8Array(9);
    for (const fail of [
      () => relay.encrypt(junk, body, options),
      () => relay.generateReEncryptionKey(junk, publicKey),
      () => relay.reEncryptKem(ct.kem, junk),
    ]) {
      expect(fail).toThrow(RelayError);
    }
    const text = "text" as unknown as Uint8Array;
    expect(() => relay.decrypt(secretKey, ct, { aad: text })).toThrow(TypeError);
    expect(() => relay.reEncryptKem(ct.kem, text)).toThrow(TypeError);
  });

  it("keeps the error type across a worker boundary without leaking unknown errors", () => {
    for (const Type of [DecryptFailed, MalformedEnvelope, WasmInitError, RelayError, TypeError]) {
      const copy = fromErrorData(structuredClone(toErrorData(new Type("reason"))));
      expect(copy.constructor).toBe(Type);
      expect(copy.message).toBe("reason");
    }
    expect(toErrorData(new Error("internal detail"))).toEqual({
      name: "RelayError", message: "Relay worker operation failed",
    });
  });

  it("refuses a different wasmModule once initialized", async () => {
    using first = await Relay.init();
    await expect(Relay.init({ wasmModule: "https://relay.invalid/other.wasm" })).rejects.toThrow(WasmInitError);
    expect(first.generateKeyPair().publicKey.length).toBeGreaterThan(0);
    using again = await Relay.init();
    expect(again).toBeInstanceOf(Relay);
  });
});
