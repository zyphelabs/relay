// Drop into the Vault SDK alongside index.ts. The SDK owns the transport codecs.
import { Relay, type EnvelopeFormat } from "@zyphelabs/relay";
import {
  aadFor, deriveRecoveryCodeKek, unwrapSecretKey, wrapSecretKey,
  type DocumentIds, type RetrievedDocumentResponse,
} from "@zyphelabs/vault-crypto";
import { fromBase64, toBase64 } from "./index.js";

export type { RetrievedDocumentResponse } from "@zyphelabs/vault-crypto";

export class VaultCrypto {
  private constructor(private readonly relay: Relay) {}

  static async init(context: Uint8Array, suiteId = 1, options: { envelopeFormat?: EnvelopeFormat } = {}) {
    if (suiteId !== 1) throw new Error("Unsupported Vault suite");
    return new VaultCrypto(await Relay.init({ context, envelopeFormat: options.envelopeFormat }));
  }

  static deriveRecoveryCodeKek = deriveRecoveryCodeKek;
  wrapSecretKey = wrapSecretKey;
  unwrapSecretKey = unwrapSecretKey;

  generateUserKeypair() {
    return this.relay.generateKeyPair({ tagged: false });
  }

  generateReEncryptionKey(sk: Uint8Array, recipient: Uint8Array) {
    return this.relay.generateReEncryptionKey(sk, recipient);
  }

  encryptDocument(pk: Uint8Array, body: Uint8Array, ids: DocumentIds): RetrievedDocumentResponse {
    const { kem, dem } = this.relay.encrypt(pk, body, { aad: aadFor(ids) });
    return {
      kemCiphertext: toBase64(kem),
      dem: { nonce: toBase64(dem.nonce), ciphertext: toBase64(dem.ciphertext) },
    };
  }

  decryptDocument(sk: Uint8Array, envelope: RetrievedDocumentResponse, ids: DocumentIds) {
    const { kemCiphertext, dem } = envelope;
    return this.relay.decrypt(sk, {
      kem: fromBase64(kemCiphertext),
      dem: { nonce: fromBase64(dem.nonce), ciphertext: fromBase64(dem.ciphertext) },
    }, { aad: aadFor(ids) });
  }

  destroy() {
    this.relay.destroy();
  }
}
