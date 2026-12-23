---
default: major
---

Harden the public API before the first published release.

- Bound the queue of the `_async` methods. Calls beyond `max_queued_requests` fail with `PreCoreError::Busy`.
- Return a single `PreCoreError::DecryptFailed` for a wrong key, a damaged envelope or wrong associated data.
- Return rekeys in a buffer that is wiped on drop, and wipe rekeys and plaintext owned by the `_async` methods.
- Report a missing entropy source as an error instead of panicking.
- Add `Rekey`, `load_rekey`, `re_encrypt_with` and `kem_re_encrypt_with` to parse a rekey once for many hops.
- Put the `_async` methods behind the default `async` feature. Tokio is now optional.
- Declare Rust 1.88 as the minimum version, mark the error enums `#[non_exhaustive]` and remove `InvalidDekLength`.
