#!/usr/bin/env bash
# Run a fresh local Vault against Relay. Do not copy deployment secrets or data.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
vault="${VAULT_SOURCE:-$root/../zyphe-vault}"
crypto="${VAULT_CRYPTO_SOURCE:-$root/../zyphe-vault-crypto}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p packages/sdk node_modules/@zyphelabs scripts
cp -R "$vault"/{src,tests,migrations,Cargo.lock,package.json,vite.config.ts} .
cp -R "$vault"/packages/sdk/{src,tsconfig.json,package.json} packages/sdk/
cp "$vault/scripts/e2e.mjs" scripts/
cp "$root/integrations/vault/relay.ts" packages/sdk/src/
ln -s "$root" node_modules/@zyphelabs/relay
ln -s "$crypto" node_modules/@zyphelabs/vault-crypto
for dep in vite playwright @types; do ln -s "$root/node_modules/$dep" "node_modules/$dep"; done

python3 - "$root" "$vault" <<'PY'
from pathlib import Path
import json, re, sys
root, vault = sys.argv[1:]
manifest = (Path(vault) / "Cargo.toml").read_text()
dependency = 'zyphe-pre-core = { package = "zyphe-relay", path = ' + json.dumps(root) + ' }'
manifest, count = re.subn(r'^zyphe-pre-core = .*$', lambda _: dependency, manifest, flags=re.MULTILINE)
assert count == 1, "Expected one Vault crypto dependency"
Path("Cargo.toml").write_text(manifest)
sdk = Path("packages/sdk/src/index.ts")
source = sdk.read_text()
assert '"@zyphelabs/vault-crypto"' in source
sdk.write_text(source.replace('"@zyphelabs/vault-crypto"', '"./relay.js"'))
PY

export CARGO_TARGET_DIR="$root/target/vault"
cargo test --test api --quiet
"$root/node_modules/.bin/tsc" -p packages/sdk/tsconfig.json
node --test tests/sdk.test.mjs
unset VAULT_TEST_S3_ENDPOINT
VAULT_TEST_BINARY="$CARGO_TARGET_DIR/debug/zyphe-vault" node scripts/e2e.mjs
