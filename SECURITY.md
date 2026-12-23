# Security model

Relay is experimental. No independent cryptographic audit has been completed for this extraction. Functional tests and successful interoperability do not establish security. Review the construction, parameter estimates, sampling, side channels, serialization, and hybrid composition before production use.

## Trust boundaries

- The construction targets honest re-encryption attack (HRA) security. Do not assume chosen-ciphertext security, protection against proxy and recipient collusion, or correctness of a malicious proxy. The proxy cannot verify the body. Treat transformed output as untrusted until authenticated decryption succeeds.
- A rekey delegates between keys. It has no cryptographic scope for a particular object, tenant, time window or grant. A party holding a rekey and other ciphertexts for the same source key may be able to transform them too. Use separate source keys when isolation is required. Protect rekeys as sensitive capabilities.
- Authenticate recipient keys and authorize every hop independently. An envelope tag does not establish sender identity. Anyone with the recipient's public key can create a fresh valid envelope. Use authenticated application state for identity, freshness, revocation and replay protection.
- Use distinct, unambiguous AAD across applications and records. Check the expected format from trusted state when requiring V2. V1 and V2 readers coexist. Key tags, hop counts and parsed headers are routing metadata. A two-hop check on a mutable counter is not an authorization guarantee.
- Do not expose decryption diagnostics as an oracle. Return uniform errors for invalid inputs. `DecryptFailed` covers every failure that depends on a key or on authenticated data. Header and suite errors describe public metadata only. Raw coefficient and content-key decryption stay private. The regression test in `src/primitive_tests.rs` illustrates the danger of revealing raw output.
- Revocation cannot erase previously obtained plaintext, keys, rekeys or ciphertext. Plan for independent key rotation and re-encryption.

## Deployment

Enforce size and concurrency limits before decoding input. The Rust `_async` queue is bounded per engine, not per client. Handle `Busy` by shedding load. Clear caller-owned secrets and plaintext buffers. Rust uses zeroizing buffers for selected secret material. JavaScript copies, allocator state, crash dumps and runtime caches may persist. Workers provide responsiveness and share the application's trust boundary. Load WASM and scripts from a trusted pinned build.

The fixture keys published with the tests are deliberately public. Never use them for real data. The old OpenFHE wire format is incompatible. Do not overwrite an existing context to work around a load failure.

## Reporting

Send a private vulnerability report through the repository's security advisory channel when enabled or through an existing private Zyphe support channel. Include the revision, target, affected API and a minimal reproduction with synthetic data. Keep sensitive details out of public issues.
