#!/usr/bin/env bash
set -euo pipefail
project=$(cd -- "$(dirname -- "$0")" && pwd)
root=${SAFEIOT_ZEPHYR_ROOT:-/mnt/safeiot-zephyr}
scratch=${SAFEIOT_INFERENCE_SCRATCH:-"$project/.build"}
export PATH="$root/tools/usr/bin:$PATH"
export LD_LIBRARY_PATH="$root/tools/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export ZEPHYR_BASE="$root/zephyr"
export ZEPHYR_TOOLCHAIN_VARIANT=host
export PYTHONDONTWRITEBYTECODE=1
export CMAKE_BUILD_PARALLEL_LEVEL=8
revision=8d404de73acf7687831e16d88e86e4f73cfddf8e
mkdir -p "$scratch/cache/zephyr"
if [[ ! -d "$scratch/tflite-micro/.git" ]]; then
    git init -q "$scratch/tflite-micro"
    git -C "$scratch/tflite-micro" remote add origin https://github.com/zephyrproject-rtos/tflite-micro.git
fi
if [[ $(git -C "$scratch/tflite-micro" rev-parse --verify HEAD 2>/dev/null || true) != "$revision" ]]; then
    git -C "$scratch/tflite-micro" fetch --depth 1 origin "$revision"
    git -C "$scratch/tflite-micro" checkout --detach FETCH_HEAD
fi
test "$(git -C "$ZEPHYR_BASE" rev-parse HEAD)" = 3568e1b6d5cdd51a6b964a2a1d6d29200fea2056
test "$(git -C "$scratch/tflite-micro" rev-parse HEAD)" = "$revision"
cd "$root"
source .venv/bin/activate
west build -b native_sim/native/64 "$ZEPHYR_BASE/samples/modules/tflite-micro/hello_world" \
    -d "$scratch/native" -- -DZEPHYR_MODULES="$scratch/tflite-micro" \
    -DUSER_CACHE_DIR="$scratch/cache/zephyr" \
    "-DEXTRA_CPPFLAGS=-ffile-prefix-map=$scratch=/build;-ffile-prefix-map=$ZEPHYR_BASE=/zephyr"
