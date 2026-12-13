#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p fuzz/corpus/codecs
python3 - <<'PY'
import base64, json, pathlib
fixtures = pathlib.Path("packages/relay/test/fixtures")
out = pathlib.Path("fuzz/corpus/codecs")
for name in ("context.bin", "client_pk.bin", "client_sk.bin"):
    (out / name).write_bytes((fixtures / name).read_bytes())
(out / "tagged").write_bytes(b"ZPK\x01\x01\0\0\0" + (out / "client_pk.bin").read_bytes())
for name in ("owner", "delegate_v2", "employee_v2"):
    fixture = json.loads((fixtures / (name + ".json")).read_text())
    kem = base64.b64decode(fixture["envelope"]["kemCiphertext"])
    (out / name).write_bytes(kem)
    (out / (name + ".inner")).write_bytes(kem[8:])
PY
cargo +nightly fuzz run codecs -- -max_total_time="${FUZZ_SECONDS:-60}" -max_len=4194304
