"""Cross-check the clean ELF fixtures with GNU binutils and OpenSSL."""

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from fixtures import run_linux


def audit(bundle):
    with TemporaryDirectory(dir=bundle.parent) as work:
        directory = Path(work)
        name = directory.name
        shutil.copyfile(bundle / "firmware.elf", directory / "firmware.elf")
        run_linux(["objcopy", "--dump-section", f".safebom.model={name}/model.tflite", "--dump-section",
                   f".safebom.cert={name}/signer.der", "--dump-section", f".safebom.signature={name}/model.sig",
                   f"{name}/firmware.elf", f"{name}/copy.elf"], bundle.parent)
        for filename in ("model.tflite", "signer.der", "model.sig"):
            if (directory / filename).read_bytes() != (bundle / "build-inputs" / filename).read_bytes():
                raise ValueError(f"Packaged {filename} disagrees with its build input")
        run_linux(["openssl", "x509", "-inform", "DER", "-in", f"{name}/signer.der",
                   "-noout", "-pubkey", "-out", f"{name}/key.pem"], bundle.parent)
        run_linux(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", f"{name}/key.pem",
                   "-rawin", "-in", f"{name}/model.tflite", "-sigfile", f"{name}/model.sig"],
                  bundle.parent, quiet=True)
        linker_map = (bundle / "build-inputs" / "firmware.map").read_text(encoding="utf-8")
        if "fixture_runtime_version" not in linker_map or "fixture_runtime_descriptor" not in linker_map:
            raise ValueError("Controlled runtime symbols are absent from the linker map")
        return {"bundle": bundle.name, "model_sha256": hashlib.sha256(
                    (directory / "model.tflite").read_bytes()).hexdigest(),
                "certificate_sha256": hashlib.sha256((directory / "signer.der").read_bytes()).hexdigest(),
                "signature_verified_by_openssl": True, "fixture_runtime_symbols_in_linker_map": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", nargs="+", type=Path)
    args = parser.parse_args()
    results = [audit(bundle.resolve()) for bundle in args.bundle]
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
