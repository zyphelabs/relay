# Zyphe Relay

Lattice-based proxy re-encryption for Rust, Node.js, browsers and Web Workers.

Alice encrypts a payload once. She uses her secret key and Bob's authenticated public key to generate a re-encryption key. A proxy uses that key to transform the encrypted content key for Bob. The encrypted body stays byte-for-byte unchanged. Bob checks the authentication tag before receiving plaintext. A second delegation can transfer access from Bob to Carol.

The current suite targets post-quantum security under lattice assumptions. It has not undergone an independent cryptographic review. See [SECURITY.md](SECURITY.md) for the threat model and deployment guidance.

## Rust

Use a local dependency while working from sibling checkouts.

```toml
[dependencies]
zyphe-relay = { path = "../zyphe-relay" }
```

```rust
use zyphe_relay::{Relay, PreCoreError};

fn main() -> Result<(), PreCoreError> {
    let relay = Relay::new()?;
    let (alice_sk, alice_pk) = relay.keygen_tagged()?;
    let (bob_sk, bob_pk) = relay.keygen_tagged()?;
    let aad = b"example/v1/record-42";
    let encrypted = relay.encrypt(&alice_pk, b"hello", aad)?;
    let rekey = relay.rekey_gen(&alice_sk, &bob_pk)?;

    // The proxy only needs the public parameters, ciphertext and rekey.
    let delegated = relay.re_encrypt(encrypted, &rekey)?;
    assert_eq!(relay.decrypt(&bob_sk, &delegated, aad)?, b"hello");
    Ok(())
}
```

For a proxy storing the body separately, call `kem_re_encrypt` or `kem_re_encrypt_async` on the KEM bytes. A proxy that serves many envelopes for one delegation can parse the rekey once with `load_rekey` and pass it to `re_encrypt_with`, or to `kem_re_encrypt_with` for the KEM alone.

The `_async` methods run on a Tokio blocking pool. At most 32 operations run at once and 128 more wait. Further calls fail with `PreCoreError::Busy`. Waiting calls hold their input in memory, so set `max_concurrent_requests` and `max_queued_requests` in `PreEngineOptions` to fit the host. Synchronous users can drop Tokio with `default-features = false`.

`decrypt` reports an unsupported header or suite as such. A wrong key, a damaged envelope and wrong associated data all return `PreCoreError::DecryptFailed`. The crate requires Rust 1.88. The Rust API also exposes `MultiSuiteEngine` for migration tests. Only suite 1 is supported for real data.

## JavaScript and TypeScript

Install the local package with `npm install ../zyphe-relay`. The package includes compiled JavaScript, declarations and WebAssembly. There are no npm runtime dependencies.

### Usage Example

```typescript
import { Relay } from "@zyphelabs/relay";

using relay = await Relay.init();
const alice = relay.generateKeyPair();
const bob = relay.generateKeyPair();
const aad = new TextEncoder().encode("example/v1/record-42");
const plaintext = new TextEncoder().encode("hello");
const encrypted = relay.encrypt(alice.publicKey, plaintext, { aad });
const rekey = relay.generateReEncryptionKey(alice.secretKey, bob.publicKey);

try {
  const delegated = relay.reEncrypt(encrypted, rekey);
  const opened = relay.decrypt(bob.secretKey, delegated, { aad });
  if (new TextDecoder().decode(opened) !== "hello") throw Error("Unexpected payload");
  opened.fill(0);
} finally {
  alice.secretKey.fill(0);
  bob.secretKey.fill(0);
  rekey.fill(0);
  plaintext.fill(0);
}
```

- Without explicit resource management, call `relay.destroy()` in a `finally` block. `using` also needs `Symbol.dispose` at run time, which WebKit does not provide yet, so use `destroy()` in code that must run in Safari.
- Supply associated data as a `Uint8Array` from trusted application state. Use `new Uint8Array()` to explicitly omit it. The envelope contains `{ kem, dem: { nonce, ciphertext } }` as binary arrays. Encode them separately for JSON.
- `reEncrypt` returns a new KEM and shares the input DEM buffers. Treat them as immutable. `reEncryptKem(kem, rekey)` operates on the KEM alone.
- `Relay.init({ context, envelopeFormat: 1 })` loads serialized public parameters and opts into older V1 writes. New keypairs carry a suite tag. Pass `{ tagged: false }` to generate untagged ZPRE keys.
- Use `RelayWorker` from `@zyphelabs/relay/worker` to keep browser work off the main thread. Await `RelayWorker.init()` and each operation. Call `destroy()` to terminate the worker. Use ES module workers in Vite. Deploy the glue and WASM assets together. A custom `wasmModule` can be supplied on the first direct initialization in a JS realm. A different one on a later call throws `WasmInitError`.
- Bundlers that do not rewrite `new URL(..., import.meta.url)`, such as esbuild, need the module passed explicitly. Import `@zyphelabs/relay/relay_bg.wasm` as bytes or a URL and pass it as `wasmModule`. For `RelayWorker`, also bundle `@zyphelabs/relay/worker-runtime` as its own entry point and pass a worker created from it: `RelayWorker.init({ worker: new Worker("/worker-runtime.js", { type: "module" }), wasmModule })`.
- Failures throw `RelayError` or a subclass, also from `RelayWorker`. Arguments of the wrong type throw `TypeError`. `DecryptFailed` never states a reason.

## Protocol and limits

The same Rust implementation runs natively and in WASM. Suite 1 uses BGVrns with BV key switching, noise flooding and fixed parameters, plus XChaCha20-Poly1305 with a random 32-byte content key and 24-byte nonce. The ring dimension is 8192, the plaintext modulus is 2 and the digit size is 10. The parameters target two delegation hops. The statistical parameter is 40 with a configured adversarial query count of 1,048,576. These are construction parameters, not a measured quantum security level.

| Object | Untagged binary size |
| --- | ---: |
| Public context | 83 B |
| Secret key | 139,272 B |
| Public key | 278,538 B |
| Re-encryption key | 3,342,392 B |
| Fresh KEM including header | 278,546 B |
| Transformed KEM including header | 163,858 B |

Key tags add eight bytes. The symmetric body adds a 16-byte tag and a separate nonce. Budget memory for the entire payload and copies across the WASM boundary.

- Inner archives use `ZPRE`. Tagged keys prepend `ZPK || 0x01 || suite_id_le32`.
- KEM headers use `ZP || format_u8 || hops_u8 || suite_id_le32`. A transformation preserves format and suite.
- V2 authenticates `ZPAAD || 0x02 || suite_id_le32 || caller_aad`. V1 authenticates only caller AAD. Hop count changes during delegation and is unauthenticated.
- Existing pure-Rust ZPRE V1/V2 vectors are covered by interoperability tests. Old OpenFHE binary archives require a separate migration.

## Development

Use the pinned Rust toolchain, Node 22.12+ and wasm-pack 0.13.1. The repository includes generated assets for Git and local consumers.

```sh
cargo test --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
scripts/check-runtime.sh
rustup target add wasm32-unknown-unknown
npm ci
npm run build
npm run typecheck
npm test
npm run test:interop
npx playwright install chromium firefox webkit
BROWSERS=chromium,firefox,webkit npm run test:browser
```

Use `cargo bench --bench pre_bench` for operation timings and `cargo bench --bench concurrent` for queued latency. The optional Vault consumer test lives under `integrations/vault` and runs with `npm run test:vault` in a development checkout with both sibling projects available.

## References and license

The construction follows the [OpenFHE implementation](https://github.com/openfheorg/openfhe-development) and [Cohen et al., HRA-Secure Homomorphic Lattice-Based Proxy Re-Encryption with Tight Security](https://eprint.iacr.org/2024/681).

[AGPL-3.0-only](./LICENSE). See [NOTICE](./NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md) for attribution and commercial licensing.
