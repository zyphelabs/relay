import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { Relay, inspectEnvelope, inspectKey } from '@zyphelabs/relay';

const [mode, dir] = process.argv.slice(2);
const read = name => new Uint8Array(readFileSync(join(dir, name)));
const json = name => JSON.parse(readFileSync(join(dir, name), 'utf8'));
const write = (name, bytes) => writeFileSync(join(dir, name), bytes);
const encode = b => Buffer.from(b).toString('base64');
const decode = s => new Uint8Array(Buffer.from(s, 'base64'));
const pack = ({ kem, dem }) => ({
  kemCiphertext: encode(kem), dem: { nonce: encode(dem.nonce), ciphertext: encode(dem.ciphertext) },
});
const unpack = ({ kemCiphertext, dem }) => ({
  kem: decode(kemCiphertext), dem: { nonce: decode(dem.nonce), ciphertext: decode(dem.ciphertext) },
});
const context = read('context.bin');
const relay = await Relay.init({ context });
const v1 = await Relay.init({ context, envelopeFormat: 1 });
const aad = Uint8Array.of(0xff, 0, 3, 0x80);
const body = new TextEncoder().encode('fresh WASM -> Rust -> WASM');
if (mode === 'generate') {
  const { publicKey, secretKey } = relay.generateKeyPair();
  const delegate = relay.generateKeyPair();
  const rk = relay.generateReEncryptionKey(secretKey, delegate.publicKey);
  write('delegate.sk', delegate.secretKey);
  write('grant.rk', rk);
  write('second.rk', relay.generateReEncryptionKey(delegate.secretKey, publicKey));
  const ct = relay.encrypt(publicKey, body, { aad });
  write('exchange.json', JSON.stringify({
    pk: encode(publicKey), sk: encode(secretKey), aad: encode(aad), plaintext: encode(body),
    envelope: pack(v1.encrypt(publicKey, body, { aad })), envelopeV2: pack(ct),
    delegated: pack(relay.reEncrypt(ct, rk)),
  }));
} else if (mode === 'verify') {
  const sk = decode(json('exchange.json').sk);
  for (const [file, format, hopCount, key] of [
    ['reply.json', 1, 0, sk], ['reply_v2.json', 2, 0, sk],
    ['delegated.json', 2, 1, read('delegate.sk')], ['two_hops.json', 2, 2, sk],
    ['rust.json', 2, 0, read('rust.sk')],
  ]) {
    const ct = unpack(json(file));
    assert.deepEqual(inspectKey(key), { suiteId: 1, kind: 'secret' });
    assert.deepEqual(inspectEnvelope(ct.kem), { formatVersion: format, hopCount, suiteId: 1 });
    assert.deepEqual(relay.decrypt(key, ct, { aad }), body);
    assert.throws(() => relay.decrypt(key, ct, { aad: new Uint8Array() }));
  }
  console.log('PASS: V1/V2, tagged keys, WASM and Rust proxy hops, binary AAD');
} else {
  throw Error('usage: wasm-exchange.mjs generate|verify <directory>');
}
relay.destroy();
v1.destroy();
