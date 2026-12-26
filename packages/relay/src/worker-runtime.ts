import { toErrorData } from "./errors.js";
import { Relay } from "./index.js";
import type { Request } from "./worker.js";

let relay: Relay;
self.onmessage = async ({ data }: MessageEvent<Request>) => {
  const { id } = data;
  function reply(result: unknown, ...buffers: Uint8Array[]) {
    self.postMessage({ id, result }, { transfer: buffers.map(b => b.buffer as ArrayBuffer) });
  }
  try {
    switch (data.method) {
      case "init":
        relay = await Relay.init(...data.args);
        return reply(undefined);
      case "generateKeyPair": {
        const pair = relay.generateKeyPair(...data.args);
        return reply(pair, pair.publicKey, pair.secretKey);
      }
      case "generateReEncryptionKey": {
        const key = relay.generateReEncryptionKey(...data.args);
        return reply(key, key);
      }
      case "encrypt": {
        const ct = relay.encrypt(...data.args);
        return reply(ct, ct.kem, ct.dem.nonce, ct.dem.ciphertext);
      }
      case "reEncryptKem": {
        const kem = relay.reEncryptKem(...data.args);
        return reply(kem, kem);
      }
      case "decrypt": {
        const body = relay.decrypt(...data.args);
        return reply(body, body);
      }
    }
  } catch (error) {
    self.postMessage({ id, error: toErrorData(error) });
  } finally {
    if (data.method === "decrypt" || data.method === "generateReEncryptionKey") data.args[0].fill(0);
    if (data.method === "encrypt" || data.method === "reEncryptKem") data.args[1].fill(0);
  }
};
