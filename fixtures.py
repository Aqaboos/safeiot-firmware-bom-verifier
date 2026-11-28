"""Build a controlled firmware image and independently authored BOM declarations."""

import argparse
import json
import os
import shutil
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from verify import FILES, RUNTIME_REF, SIGNER_REF, sha256


ROOT = Path(__file__).resolve().parent
MODEL_BASE = (
    "https://raw.githubusercontent.com/tensorflow/tflite-micro/"
    "8efacb0447638d7a29bae947526d27535a4bd1e2/"
    "tensorflow/lite/micro/examples/hello_world/models/"
)
VARIANTS = {
    "float": ("ee939863195ca37ce063b18e14fb82aa0d98db6596ba41095757f6b560da1070", "1.0.0", 1),
    "int8": ("505ee4fae7fa46ab67bea4c08b4969eb3eb8b9114c50595ec4a29d9a27993202", "2.1.0", 2),
}
RUNTIME_ID = "urn:safeiot:fixture:runtime"
CERT_ID = "urn:safeiot:fixture:certificate"


def digest_entry(digest):
    return [{"alg": "SHA-256", "content": digest}]


def write_json(file, data):
    file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def subject(digest):
    return {"type": "firmware", "name": "controlled-safeiot-fixture",
            "version": "1.0.0", "hashes": digest_entry(digest)}


def bom(digest, component):
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"component": subject(digest)}, "components": [component]}


def run_linux(args, folder, *, quiet=False):
    if os.name == "nt":
        command = ["wsl", "-d", "Ubuntu", "--cd", folder.as_posix(), "--", *args]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL if quiet else None)
    else:
        subprocess.run(args, cwd=folder, check=True, stdout=subprocess.DEVNULL if quiet else None)


def build_fixture(bundle, model_file=None, variant="float"):
    bundle.mkdir(parents=True, exist_ok=True)
    model_digest, runtime_version, serial = VARIANTS[variant]
    model_source = MODEL_BASE + f"hello_world_{variant}.tflite"
    if model_file is None:
        with urllib.request.urlopen(model_source, timeout=30) as response:
            model = response.read()
    else:
        model = model_file.read_bytes()
    if sha256(model) != model_digest:
        raise ValueError("TFLite fixture does not match the pinned SHA-256")

    # A fixed, publicly computable seed keeps the fixture reproducible. It is a
    # test credential for the controlled fixture and has no trust relationship.
    test_key = Ed25519PrivateKey.from_private_bytes(bytes(range(serial, serial + 32)))
    signer_name = f"SafeIoT {variant} synthetic fixture signer"
    test_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, signer_name)])
    certificate = (x509.CertificateBuilder()
                   .subject_name(test_name).issuer_name(test_name).public_key(test_key.public_key())
                   .serial_number(serial).not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
                   .not_valid_after(datetime(2040, 1, 1, tzinfo=timezone.utc))
                   .sign(test_key, algorithm=None).public_bytes(serialization.Encoding.DER))

    inputs = bundle / "build-inputs"
    inputs.mkdir(exist_ok=True)
    (inputs / "model.tflite").write_bytes(model)
    (inputs / "signer.der").write_bytes(certificate)
    (inputs / "model.sig").write_bytes(test_key.sign(model))
    for source in ("firmware.c", "runtime.c", "assets.S"):
        shutil.copyfile(ROOT / source, inputs / source)
    build_variant = ["-DFIXTURE_INT8"] if variant == "int8" else []
    run_linux(["gcc", "-nostdlib", "-static", "-fno-pie", "-no-pie", "-ffreestanding", *build_variant,
               "-Wl,--build-id=none", "-Wl,-Map,firmware.map", "-o", "../firmware.elf",
               "firmware.c", "runtime.c", "assets.S"], inputs)

    digest = sha256((bundle / "firmware.elf").read_bytes())
    software = {"type": "library", "name": "fixture-runtime", "version": runtime_version,
                "bom-ref": RUNTIME_ID}
    crypto = {"type": "cryptographic-asset", "name": signer_name,
              "bom-ref": CERT_ID, "hashes": digest_entry(sha256(certificate)),
              "cryptoProperties": {"assetType": "certificate"}}
    ai = {"type": "machine-learning-model", "name": f"TFLite Micro Sine Model ({variant})",
          "bom-ref": "urn:safeiot:fixture:model", "hashes": digest_entry(model_digest),
          "properties": [{"name": RUNTIME_REF, "value": RUNTIME_ID},
                         {"name": SIGNER_REF, "value": CERT_ID}]}
    for kind, component in (("software", software), ("crypto", crypto), ("model", ai)):
        write_json(bundle / FILES[kind], bom(digest, component))
    write_json(bundle / "provenance.json",
               {"firmware": "Controlled x86-64 freestanding ELF compiled from repository sources",
                "runtime": "Synthetic runtime identity marker; inference is absent",
                "model": {"source": model_source, "sha256": model_digest, "license": "Apache-2.0"},
                "crypto": "Locally generated public test certificate and Ed25519 model signature",
                "expected_firmware_sha256": digest})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--model", type=Path, help="Use verified local upstream model instead of downloading")
    parser.add_argument("--variant", choices=VARIANTS, default="float")
    args = parser.parse_args()
    build_fixture(args.output.resolve(), args.model, args.variant)


if __name__ == "__main__":
    main()
