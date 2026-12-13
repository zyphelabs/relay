# Vault consumer test

Run `npm run test:vault` from the Relay checkout after `npm ci`. The test expects sibling checkouts of `zyphe-vault` and `zyphe-vault-crypto` with the latter's npm dependencies installed. Set `VAULT_SOURCE` and `VAULT_CRYPTO_SOURCE` to override the paths. Chromium for Playwright must be installed. The upstream Vault test creates synthetic credentials and uses a fresh local database.

The script builds a temporary copy of the Vault service and SDK, leaving the source trees and their lockfiles unchanged. It substitutes Relay under the existing Rust dependency name, then switches the SDK's crypto import to [relay.ts](./relay.ts). The adapter delegates key generation, rekeys, encryption and authenticated opening to Relay. The Rust service performs the proxy hops. The existing Vault package still supplies recovery, key wrapping and canonical AAD. Its entry point can cause the bundler to include its old WASM asset as well. Split these helpers into a dedicated entry point before replacing the production dependency.

This adapter covers the methods used by the standalone Vault SDK. It is not part of the npm or crates.io distribution. To integrate it in a development checkout, use the same Rust dependency alias, add the Relay package to the SDK, place the adapter alongside the SDK index and change its crypto import and re-exports to `./relay.js`. Pin both dependencies to reviewed revisions for releases.

## Existing installations

The Vault checkout tested here pins `dd6c8fd`, prior to the Rust serialization change. Its OpenFHE context, keys, rekeys and ciphertexts cannot be loaded by Relay. The outer V1 header alone cannot distinguish the two implementations.

Inventory persisted formats before rollout. Keep a working old reader and backups. On a trusted owner endpoint, open legacy payloads, generate new keys, re-encrypt using fresh content keys, verify reads and re-issue delegations. Preserve the old copy until the transition has been verified. This integration test never performs that migration.
