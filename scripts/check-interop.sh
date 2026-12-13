#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exchange="$(mktemp -d)"
trap 'rm -rf "$exchange"' EXIT
# Seal fresh documents to the existing raw WASM test pair as well as the
# fresh tagged pairs generated below. Keep the committed fixtures unchanged.
cp packages/relay/test/fixtures/client_{pk,sk}.bin "$exchange/"
cargo run --locked -p zyphe-relay --example gen_wasm_fixtures -- "$exchange"
RELAY_FIXTURES="$exchange" npx vitest run packages/relay/test/interop.test.ts
node scripts/wasm-exchange.mjs generate "$exchange"
cargo run --locked -p zyphe-relay --example verify_wasm_exchange -- "$exchange"
node scripts/wasm-exchange.mjs verify "$exchange"
