#!/usr/bin/env bash
set -euo pipefail
project=$(cd -- "$(dirname -- "$0")" && pwd)
root=${SAFEIOT_ZEPHYR_WORKSPACE:?Set SAFEIOT_ZEPHYR_WORKSPACE to your Zephyr west workspace}
root=$(cd -- "$root" && pwd)
[[ -d "$root/.west" && -d "$root/zephyr" ]] || { echo "Missing Zephyr west workspace at $root" >&2; exit 2; }
cd "$root"
mkdir -p app/assets "$root/tmp"
export TMPDIR="$root/tmp"
export PYTHONDONTWRITEBYTECODE=1
if [[ -d "$root/tools/usr/bin" ]]; then
    export PATH="$root/tools/usr/bin:$PATH"
    export LD_LIBRARY_PATH="$root/tools/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
if [[ -f .venv/bin/activate ]]; then source .venv/bin/activate; fi
if [[ -z "${ZEPHYR_TOOLCHAIN_VARIANT:-}" ]] && command -v arm-none-eabi-gcc >/dev/null; then
    export ZEPHYR_TOOLCHAIN_VARIANT=cross-compile
    export CROSS_COMPILE="$(dirname -- "$(command -v arm-none-eabi-gcc)")/arm-none-eabi-"
fi

fixture="$root/asset-fixture"
model=()
if [[ -f "$fixture/build-inputs/model.tflite" ]]; then
    model=(--model "$fixture/build-inputs/model.tflite")
fi
python "$project/../fixtures.py" "$fixture" "${model[@]}"
cp "$project"/{CMakeLists.txt,prj.conf,main.c,assets.S,evidence.ld} app/
cp "$fixture/build-inputs/runtime.c" app/
cp "$fixture"/build-inputs/{model.tflite,signer.der,model.sig} app/assets/
west build -b nrf52840dk/nrf52840 app -d build -- -DCONFIG_MINIMAL_LIBC=y
