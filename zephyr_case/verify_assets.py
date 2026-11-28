"""Verify linked model/signer evidence in a Cortex-M Zephyr ELF."""
import argparse
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from elftools.elf.elffile import ELFFile


def verify(firmware, assets):
    with firmware.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 32 or not elf.little_endian or (
            elf.header.e_machine, elf.header.e_type
        ) != ("EM_ARM", "ET_EXEC"):
            raise ValueError("Expected an ARM ELF32 executable")
        if elf.get_section_by_name(".symtab").get_symbol_by_name("z_cstart") is None:
            raise ValueError("Missing Zephyr startup symbol")
        loads = list(elf.iter_segments(type="PT_LOAD"))
        records = {}
        contents = {}
        for kind, name in [("model", "model.tflite"), ("cert", "signer.der"),
                           ("signature", "model.sig"), ("runtime", None)]:
            section_name = f".safebom.{kind}"
            matches = [section for section in elf.iter_sections() if section.name == section_name]
            if len(matches) != 1:
                raise ValueError(f"Expected one {section_name} section")
            section = matches[0]
            offset = section["sh_offset"]
            length = section["sh_size"]
            if section["sh_type"] != "SHT_PROGBITS" or not section["sh_flags"] & 2 or not any(
                0 <= offset - segment["p_offset"] <= segment["p_filesz"] - length
                and section["sh_addr"] - segment["p_vaddr"] == offset - segment["p_offset"]
                for segment in loads
            ):
                raise ValueError(f"{section_name} is outside the file-backed loaded image")
            data = section.data()
            if name is not None and data != (assets / name).read_bytes():
                raise ValueError(f"{section_name} differs from build input {name}")
            contents[kind] = data
            records[kind] = dict(section=section_name, offset=offset, bytes=length,
                                 address=hex(section["sh_addr"]), sha256=hashlib.sha256(data).hexdigest())
        runtime = json.loads(contents["runtime"].rstrip(b"\0"))
        if runtime != {"name": "fixture-runtime", "version": "1.0.0"}:
            raise ValueError("Unexpected synthetic runtime metadata")
        if contents["model"][4:8] != b"TFL3":
            raise ValueError("Missing TFLite file identifier")
        certificate = x509.load_der_x509_certificate(contents["cert"])
        key = certificate.public_key()
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Expected an Ed25519 test certificate")
        key.verify(contents["signature"], contents["model"])
        return dict(architecture="ARM ELF32", zephyr_startup_symbol="z_cstart",
                    firmware_sha256=hashlib.sha256(firmware.read_bytes()).hexdigest(),
                    sections=records, ed25519_signature="verified", synthetic_runtime=runtime,
                    certificate_subject=certificate.subject.rfc4514_string())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("firmware", type=Path)
    cli.add_argument("assets", type=Path)
    args = cli.parse_args()
    print(json.dumps(verify(args.firmware, args.assets), indent=2))


if __name__ == "__main__":
    main()
