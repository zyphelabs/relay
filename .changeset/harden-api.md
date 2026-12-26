---
default: major
---

Harden the public API before the first published release.

Rust crate:

- Bound the queue of the `_async` methods. Calls beyond `max_queued_requests` fail with `PreCoreError::Busy`.
- Return a single `PreCoreError::DecryptFailed` for a wrong key, a damaged envelope or wrong associated data.
- Return rekeys in a buffer that is wiped on drop, and wipe rekeys and plaintext owned by the `_async` methods.
- Report a missing entropy source as an error instead of panicking.
- Add `Rekey`, `load_rekey`, `re_encrypt_with` and `kem_re_encrypt_with` to parse a rekey once for many hops.
- Put the `_async` methods behind the default `async` feature. Tokio is now optional.
- Declare Rust 1.88 as the minimum version, mark the error enums `#[non_exhaustive]` and remove `InvalidDekLength`.

npm package:

- Throw `RelayError` or a subclass for failures and `TypeError` for wrong argument types, also from `RelayWorker`.
- Throw `WasmInitError` when a later `init` passes a different `wasmModule`.
- Support bundlers that do not rewrite asset URLs, such as esbuild. Export `relay_bg.wasm` and `worker-runtime`, and accept `worker` and `wasmModule` in `RelayWorker.init`.
- Declare Node.js 22.12 as the minimum version.
- Share the version number of the Rust crate.
