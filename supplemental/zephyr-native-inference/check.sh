#!/usr/bin/env bash
set -euo pipefail
project=$(cd -- "$(dirname -- "$0")" && pwd)
root=${SAFEIOT_ZEPHYR_ROOT:-/mnt/safeiot-zephyr}
scratch=${SAFEIOT_INFERENCE_SCRATCH:-"$project/.build"}
elf="$scratch/native/zephyr/zephyr.exe"
source_model="$root/zephyr/samples/modules/tflite-micro/hello_world/src/model.cpp"
candidate="$scratch/zephyr-native.elf"
objcopy --strip-debug "$elf" "$candidate"

# The native simulator models a running board, so stop at a set simulated time.
timeout 15s "$candidate" -stop_at=0.10 > "$project/runtime.log" 2>&1
test "$(grep -c '^x_value: .*y_value: ' "$project/runtime.log")" = 10
if grep -Eqi 'failed|fatal|abort|assert' "$project/runtime.log"; then
    cat "$project/runtime.log"
    exit 1
fi
"$root/.venv/bin/python" "$project/check_elf.py" "$candidate" "$source_model" > "$project/evidence.json"
cp "$candidate" "$project/zephyr-native.elf"
cat "$project/runtime.log" "$project/evidence.json"
