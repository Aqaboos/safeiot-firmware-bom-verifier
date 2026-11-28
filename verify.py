"""Verify a narrow CycloneDX firmware release profile against packaged evidence."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from elftools.common.exceptions import ELFError
from native_model import MAX_ADDRESS, PAGE_SIZE, locate_model, page_interval
from schema import check_schema


FILES = {"software": "sbom.cdx.json", "crypto": "cbom.cdx.json", "model": "aibom.cdx.json"}
TYPES = {"software": "library", "crypto": "cryptographic-asset", "model": "machine-learning-model"}
RUNTIME_SECTION = ".safebom.runtime"
MODEL_SECTION = ".safebom.model"
CERT_SECTION = ".safebom.cert"
SIGNATURE_SECTION = ".safebom.signature"
CONTROLLED_SECTIONS = (RUNTIME_SECTION, MODEL_SECTION, CERT_SECTION, SIGNATURE_SECTION)
RUNTIME_REF = "safeiot:runtime:ref"
SIGNER_REF = "safeiot:signer:ref"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def elf_sections(data, *, section_names=None):
    """Return allocated ELF section evidence, optionally for specific names."""
    if len(data) < 16 or data[:4] != b"\x7fELF" or data[5:7] != b"\x01\x01":
        return {}
    x86_64 = data[4] == 2
    if x86_64:
        header = struct.Struct("<16sHHIQQQIHHHHHH")
        entry = struct.Struct("<IIQQQQIIQQ")
        segment = struct.Struct("<IIQQQQQQ")
        supported_machine = 62  # x86-64
    elif data[4] == 1:
        header = struct.Struct("<16sHHIIIIIHHHHHH")
        entry = struct.Struct("<IIIIIIIIII")
        segment = struct.Struct("<IIIIIIII")
        supported_machine = 40  # ARM
    else:
        return {}
    if len(data) < header.size:
        return {}
    (_, elf_type, machine, elf_version, _, program_offset, offset, _, header_size,
     program_entry_size, program_count, size, count, names_index) = header.unpack_from(data)
    if (elf_type != 2 or machine != supported_machine or elf_version != 1
            or header_size != header.size
            or program_entry_size != segment.size or size != entry.size
            or not program_count or not count or names_index >= count
            or program_count == 0xffff or names_index == 0xffff):
        return {}
    if (program_offset + program_count * program_entry_size > len(data)
            or offset + count * size > len(data)):
        return {}
    loaded = []
    for index in range(program_count):
        values = segment.unpack_from(data, program_offset + index * program_entry_size)
        if x86_64:
            kind, _, start, address, _, file_size, memory_size, _ = values
        else:
            kind, start, address, _, file_size, memory_size, _, _ = values
        if kind != 1:
            continue
        if start + file_size > len(data) or memory_size < file_size:
            return {}
        if x86_64 and (start % PAGE_SIZE != address % PAGE_SIZE
                       or address + memory_size > MAX_ADDRESS):
            return {}
        loaded.append((start, address, file_size, memory_size))
    if x86_64:
        page_loads = [(item, *page_interval(item[1], item[3])) for item in loaded]
    sections = [entry.unpack_from(data, offset + index * size) for index in range(count)]
    if sections[names_index][1] != 3:  # SHT_STRTAB
        return {}
    names_offset, names_size = sections[names_index][4:6]
    names_end = names_offset + names_size
    if names_end > len(data):
        return {}
    exact_names = (None if section_names is None else
                   [(name, name.encode("ascii") + b"\0") for name in section_names])
    # Generic callers can request all names. Bound their aggregate scan and
    # decoding cost even when section headers reference overlapping suffixes.
    name_budget = len(data)
    result = {}
    seen_names = set()
    duplicates = set()
    for name_index, kind, flags, address, start, length, *_ in sections:
        name_start = names_offset + name_index
        if name_start >= names_end:
            continue
        if exact_names is None:
            scan_end = min(names_end, name_start + name_budget)
            end = data.find(b"\0", name_start, scan_end)
            if end == -1:
                if scan_end < names_end:
                    return {}
                name_budget -= scan_end - name_start
                continue
            name_budget -= end + 1 - name_start
            name = data[name_start:end].decode("ascii", "replace")
        else:
            name = next((name for name, encoded in exact_names
                         if data.startswith(encoded, name_start, names_end)), None)
            if name is None:
                continue
        # A filtered header can still make another header's name ambiguous.
        if name in seen_names:
            duplicates.add(name)
        seen_names.add(name)
        if kind != 1 or not (flags & 2) or not length or start + length > len(data):
            continue
        # A section's on-disk bytes are evidence only when exactly one PT_LOAD
        # maps them to the claimed address. Overlapping load ranges can replace
        # those bytes (including with zero-filled memory), so abstain.
        if x86_64:
            if address + length > MAX_ADDRESS:
                continue
            first_page, end_page = page_interval(address, length)
            overlaps = [item for item, page_start, page_end in page_loads
                        if page_start < page_end and first_page < page_end and page_start < end_page]
        else:
            overlaps = [item for item in loaded
                        if address < item[1] + item[3] and item[1] < address + length]
        if len(overlaps) != 1:
            continue
        begin, base, file_size, _ = overlaps[0]
        if not (begin <= start and start + length <= begin + file_size
                and address - base == start - begin):
            continue
        result[name] = (start, data[start:start + length])
    return {name: value for name, value in result.items() if name not in duplicates}


def native_model_evidence(firmware):
    try:
        model = locate_model(firmware)
    except (ELFError, ValueError, IndexError, KeyError, TypeError, AttributeError,
            RecursionError, struct.error) as error:
        return None, str(error) or type(error).__name__
    return ({"file": "firmware.elf", "section": model["section"], "symbol": model["symbol"],
             "offset": model["file_offset"], "length": model["size"],
             "sha256": model["observed_sha256"]}, None)


def declared_hash(component):
    hashes_claimed = [item["content"].lower() for item in component.get("hashes", [])
                      if item.get("alg") == "SHA-256"]
    return hashes_claimed[0] if len(hashes_claimed) == 1 else None


def property_value(component, name):
    values = [item["value"] for item in component.get("properties", []) if item.get("name") == name]
    return values[0] if len(values) == 1 else None


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def read_bom(path):
    document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_json_object)
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.7":
        raise ValueError(f"{path.name} must be CycloneDX 1.7 JSON")
    return document


def verify(bundle):
    firmware = (bundle / "firmware.elf").read_bytes()
    digest = sha256(firmware)
    sections = elf_sections(firmware, section_names=CONTROLLED_SECTIONS)
    documents = {key: read_bom(bundle / filename) for key, filename in FILES.items()}
    for kind, document in documents.items():
        check_schema(document, FILES[kind])
    findings = []

    def record(rule, status, claim, observed, source=None):
        prefix = rule.split(".", 1)[0]
        findings.append({"rule": rule, "status": status, "claim": claim,
                         "observed": observed, "evidence": source,
                         "declaration": FILES.get(prefix, FILES["model"])})
        return status

    def compare(rule, claim, observed, source, *, requires_claim=True):
        if observed is None or (requires_claim and claim is None):
            status = "unverifiable"
        else:
            status = "verified" if claim == observed else "contradicted"
        return record(rule, status, claim, observed, source)

    def section_evidence(name):
        if name not in sections:
            return None
        offset, data = sections[name]
        return {"file": "firmware.elf", "section": name, "offset": offset,
                "length": len(data), "sha256": sha256(data)}

    def claim(kind):
        document = documents[kind]
        matches = [item for item in document.get("components", []) if item.get("type") == TYPES[kind]]
        if len(matches) > 1:
            raise ValueError(f"{FILES[kind]} contains multiple controlled components")
        return matches[0] if matches else {}

    binding = {}
    for kind, document in documents.items():
        subject = document.get("metadata", {}).get("component", {})
        binding[kind] = compare(
            f"{kind}.firmware_binding", declared_hash(subject), digest,
            {"file": "firmware.elf", "offset": 0, "length": len(firmware), "sha256": digest},
        )

    observed_runtime = None
    if RUNTIME_SECTION in sections:
        try:
            descriptor = json.loads(sections[RUNTIME_SECTION][1].rstrip(b"\0"))
            identity = [descriptor.get("name"), descriptor.get("version")]
            if all(isinstance(part, str) and part for part in identity):
                observed_runtime = identity
        except (UnicodeError, ValueError, AttributeError):
            pass
    software_claim = claim("software")
    runtime_status = compare(
        "software.embedded_runtime_metadata", [software_claim.get("name"), software_claim.get("version")],
        observed_runtime, section_evidence(RUNTIME_SECTION),
    )

    certificate = None
    certificate_fingerprint = None
    if CERT_SECTION in sections:
        try:
            certificate = x509.load_der_x509_certificate(sections[CERT_SECTION][1])
            certificate_fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        except ValueError:
            pass
    crypto_claim = claim("crypto")
    if crypto_claim and crypto_claim.get("cryptoProperties", {}).get("assetType") != "certificate":
        raise ValueError(f"{FILES['crypto']} profile requires the cryptographic asset to have assetType certificate")
    crypto_status = compare("crypto.certificate_fingerprint", declared_hash(crypto_claim),
                            certificate_fingerprint, section_evidence(CERT_SECTION),
                            requires_claim=bool(crypto_claim))

    model_claim = claim("model")
    model_evidence = section_evidence(MODEL_SECTION)
    model_abstention_reason = None
    if model_claim and model_evidence is None:
        model_evidence, model_abstention_reason = native_model_evidence(firmware)
    model_hash = model_evidence["sha256"] if model_evidence else None
    model_status = compare("model.digest", declared_hash(model_claim), model_hash, model_evidence,
                           requires_claim=bool(model_claim))
    if model_abstention_reason is not None:
        findings[-1]["abstention_reason"] = model_abstention_reason

    declared_runtime_ref = property_value(model_claim, RUNTIME_REF)
    runtime_evidence = {"model": model_evidence, "runtime": section_evidence(RUNTIME_SECTION),
                        "software_bom": FILES["software"], "model_bom": FILES["model"]}
    runtime_inputs = (binding["software"], binding["model"], runtime_status, model_status)
    if MODEL_SECTION not in sections or any(status != "verified" for status in runtime_inputs):
        record("cross.model_runtime_metadata", "unverifiable", declared_runtime_ref, None, runtime_evidence)
    else:
        compare("cross.model_runtime_metadata", declared_runtime_ref,
                software_claim.get("bom-ref"), runtime_evidence)

    signer_ref = property_value(model_claim, SIGNER_REF)
    signer_evidence = {"model": model_evidence, "certificate": section_evidence(CERT_SECTION),
                       "signature": section_evidence(SIGNATURE_SECTION),
                       "crypto_bom": FILES["crypto"], "model_bom": FILES["model"]}
    signer_inputs = (binding["crypto"], binding["model"], crypto_status, model_status)
    signer_key = certificate.public_key() if certificate else None
    if (MODEL_SECTION not in sections or any(status != "verified" for status in signer_inputs)
            or SIGNATURE_SECTION not in sections or not isinstance(signer_key, Ed25519PublicKey)):
        record("cross.model_signer", "unverifiable", signer_ref, None, signer_evidence)
    else:
        represented_ref = crypto_claim.get("bom-ref")
        try:
            signer_key.verify(sections[SIGNATURE_SECTION][1], sections[MODEL_SECTION][1])
        except InvalidSignature:
            record("cross.model_signer", "contradicted", signer_ref,
                   "signature mismatch", signer_evidence)
        else:
            compare("cross.model_signer", signer_ref, represented_ref, signer_evidence)

    statuses = {item["status"] for item in findings}
    overall = next(status for status in ("contradicted", "unverifiable", "verified") if status in statuses)
    return {"status": overall, "firmware_sha256": digest, "checks": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Directory containing firmware.elf and three BOM files")
    args = parser.parse_args()
    try:
        report = verify(args.bundle)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"error: {error}\n")
    print(json.dumps(report, indent=2))
    return {"verified": 0, "contradicted": 1, "unverifiable": 3}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
