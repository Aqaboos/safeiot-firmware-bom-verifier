"""Check a single CycloneDX model claim against the Zephyr native_sim ELF."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from elftools.common.exceptions import ELFError

RELEASE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RELEASE))
from native_model import locate_model
from schema import check_schema


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON field {key}")
        result[key] = value
    return result


def claim_hash(component):
    values = [item["content"].lower() for item in component.get("hashes", [])
              if item["alg"] == "SHA-256"]
    require(len(values) == 1 and len(values[0]) == 64,
            "each selected component must have exactly one SHA-256 claim")
    return values[0]


def claims(document):
    check_schema(document, "AI-BOM")
    require(document["specVersion"] == "1.7", "expected CycloneDX 1.7")
    firmware = document.get("metadata", {}).get("component", {})
    require(firmware.get("type") == "firmware" and "components" not in firmware,
            "metadata must identify firmware without subcomponents")
    components = document.get("components", [])
    require(len(components) == 1 and components[0]["type"] == "machine-learning-model"
            and "bom-ref" in components[0] and "components" not in components[0],
            "expected exactly one top-level model with a bom-ref and no subcomponents")
    return claim_hash(firmware), claim_hash(components[0]), components[0]["bom-ref"]


def check(data, document):
    firmware_claim, model_claim, reference = claims(document)
    observed_firmware = sha256(data)
    require(firmware_claim == observed_firmware, "firmware SHA-256 mismatch")
    model = locate_model(data)
    model.update(bom_ref=reference, claimed_sha256=model_claim)
    return {
        "status": "MATCH" if model_claim == model["observed_sha256"] else "MODEL_HASH_MISMATCH",
        "elf_sha256": observed_firmware,
        "model": model,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("ai_bom", type=Path)
    args = parser.parse_args()
    try:
        document = json.loads(args.ai_bom.read_text(encoding="utf-8"),
                              object_pairs_hook=unique_json_object)
        result = check(args.elf.read_bytes(), document)
    except (ELFError, OSError, ValueError, IndexError, RecursionError) as error:
        result = {"status": "UNVERIFIED", "reason": str(error)}
    print(json.dumps(result, indent=2))
    return {"MATCH": 0, "MODEL_HASH_MISMATCH": 1, "UNVERIFIED": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
