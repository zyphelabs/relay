#!/usr/bin/env bash
# Build the pure-Rust BGVrns PRE WASM module (`zyphe-relay`) using wasm-pack.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
OUT="$HERE/../wasm"
command -v wasm-pack >/dev/null || { echo 'wasm-pack is required to build the WASM package.' >&2; exit 1; }
# Panic locations embed absolute registry paths. Keep developer-specific rustc
# wrappers and build flags out of the byte-for-byte release comparison.
export RUSTC_WRAPPER="" RUSTC_WORKSPACE_WRAPPER=""
unset CARGO_ENCODED_RUSTFLAGS
commit="$(rustc -vV | sed -n 's/^commit-hash: //p')"
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry=/cargo/registry"
RUSTFLAGS+=" --remap-path-prefix=$(rustc --print sysroot)/lib/rustlib/src/rust=/rustc/$commit"
mkdir -p "$OUT"
wasm-pack build "$ROOT" \
    --target web \
    --out-dir "$OUT" \
    --out-name relay \
    -- --locked --no-default-features --features wasm
rm -f "$OUT/.gitignore" "$OUT/package.json" "$OUT/LICENSE" "$OUT/README.md"
printf 'Built pure-Rust WASM %s\n' "$OUT/relay_bg.wasm"
