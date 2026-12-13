#!/usr/bin/env bash
# Build an independent consumer, reject native OpenMP dependencies,
# and optionally execute it in a scratch container with only its ELF runtimes.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"
unset LD_LIBRARY_PATH LIBRARY_PATH CPLUS_INCLUDE_PATH
cargo build --locked --manifest-path tests/consumer/Cargo.toml
consumer_target="$(cargo metadata --no-deps --format-version 1 --manifest-path tests/consumer/Cargo.toml | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
binary="$consumer_target/debug/relay-consumer"
elf="$(readelf -d "$binary")"
if grep -Eiq 'NEEDED.*(libgomp|libomp)' <<<"$elf"; then
    echo "Unexpected OpenMP shared dependency" >&2
    exit 1
fi
"$binary"
if [[ "${1:-}" == "--container" ]]; then
    scratch="$(mktemp -d)"
    image="zyphe-relay-check:$$"
    trap 'docker image rm "$image" >/dev/null 2>&1 || true; rm -rf "$scratch"' EXIT
    python3 - "$binary" "$scratch" <<'PY'
import pathlib, re, shutil, subprocess, sys
binary = pathlib.Path(sys.argv[1])
root = pathlib.Path(sys.argv[2]) / 'root'
root.mkdir()
shutil.copy2(binary, root / 'consumer')
output = subprocess.check_output(['ldd', str(binary)], text=True)
if 'not found' in output:
    raise SystemExit(output)
for library in re.findall(r'(/[^\s]+)', output):
    if any(name in library.lower() for name in ('libgomp', 'libomp')):
        raise SystemExit(f'Unexpected shared dependency: {library}')
    target = root / library.lstrip('/')
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(library, target)
(root / 'tmp').mkdir(mode=0o1777)
(pathlib.Path(sys.argv[2]) / 'Dockerfile').write_text('FROM scratch\nCOPY root/ /\nENTRYPOINT ["/consumer"]\n')
PY
    docker build --quiet -t "$image" "$scratch"
    docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m "$image"
fi
