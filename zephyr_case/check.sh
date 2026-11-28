#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "$0")" && pwd)
root=${SAFEIOT_ZEPHYR_WORKSPACE:?Set SAFEIOT_ZEPHYR_WORKSPACE to your Zephyr west workspace}
root=$(cd -- "$root" && pwd)
python="$root/.venv/bin/python"
if [[ ! -x "$python" ]]; then python=$(command -v python3); fi
firmware="$root/build/zephyr/zephyr.elf"
assets="$root/app/assets"
export PYTHONDONTWRITEBYTECODE=1

"$python" "$repo/verify_assets.py" "$firmware" "$assets" | tee "$repo/evidence.json"
"$python" - "$repo" "$firmware" "$assets" <<'PY'
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

repo, firmware, assets = map(Path, sys.argv[1:])
sys.path.insert(0, str(repo))
from verify_assets import verify

records = json.loads((repo / "evidence.json").read_text())["sections"]
with TemporaryDirectory(dir=firmware.parent) as temp:
    changed = Path(temp) / "changed.elf"
    for kind in ("model", "cert", "signature", "runtime"):
        payload = bytearray(firmware.read_bytes())
        payload[records[kind]["offset"]] ^= 1
        changed.write_bytes(payload)
        try:
            verify(changed, assets)
        except ValueError as error:
            expected = ("Expecting value" if kind == "runtime"
                        else f".safebom.{kind} differs from build input")
            if expected not in str(error):
                raise
        else:
            raise AssertionError(f"Accepted modified {kind}")
        print(f"PASS rejected one-byte modification to {kind}")
PY
"$python" "$repo/bundle.py" "$firmware" "$root/asset-fixture" "$repo/arm-bundle"
