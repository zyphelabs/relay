import { DecryptFailed, Relay, inspectEnvelope } from "@zyphelabs/relay";
import { RelayWorker } from "@zyphelabs/relay/worker";

window.testRelay = async () => {
  const relay = await Relay.init();
  const worker = await RelayWorker.init();
  try {
    const a = relay.generateKeyPair();
    const b = await worker.generateKeyPair();
    const c = relay.generateKeyPair();
    const options = { aad: Uint8Array.of(0xff, 0, 0x80) };
    const body = Uint8Array.of(0, 42, 255);
    const ab = await worker.generateReEncryptionKey(a.secretKey, b.publicKey);
    const first = await worker.reEncrypt(relay.encrypt(a.publicKey, body, options), ab);
    const second = relay.reEncrypt(first, relay.generateReEncryptionKey(b.secretKey, c.publicKey));
    const opened = await worker.decrypt(c.secretKey, second, options);
    if (opened.toString() !== body.toString() || inspectEnvelope(second.kem).hopCount !== 2) throw Error("two hops");
    if (relay.decrypt(b.secretKey, first, options).toString() !== body.toString()) throw Error("first hop");
    const fresh = await worker.encrypt(a.publicKey, body, options);
    if (relay.decrypt(a.secretKey, fresh, options).toString() !== "0,42,255") throw Error("worker mutated input");
    await worker.decrypt(a.secretKey, fresh, { aad: new Uint8Array() }).then(
      () => { throw Error("wrong AAD accepted"); },
      error => { if (!(error instanceof DecryptFailed)) throw Error("worker lost the error type"); }
    );
    worker.destroy();
    await worker.generateKeyPair().then(() => { throw Error("worker still active"); }, () => {});
    return "PASS: installed SDK, worker, two hops and AAD rejection";
  } finally {
    worker.destroy();
    relay.destroy();
  }
};

window.benchRelay = async () => {
  const relay = await Relay.init();
  try {
    const { secretKey, publicKey } = relay.generateKeyPair();
    const options = { aad: new Uint8Array() };
    const measurements = [];
    for (const size of [1024, 1024 * 1024, 8 * 1024 * 1024]) {
      const body = new Uint8Array(size);
      const start = performance.now();
      const sealed = relay.encrypt(publicKey, body, options);
      const middle = performance.now();
      const opened = relay.decrypt(secretKey, sealed, options);
      if (opened.length !== size) throw Error("roundtrip failed");
      measurements.push({ size, encryptMs: middle - start, decryptMs: performance.now() - middle });
    }
    return measurements;
  } finally {
    relay.destroy();
  }
};
