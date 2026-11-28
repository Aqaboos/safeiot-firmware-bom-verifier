"""Compare component, packaged-signature, and cross-BOM checks on one benchmark."""

import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify import CERT_SECTION, MODEL_SECTION, SIGNATURE_SECTION, elf_sections, verify


CROSS = {"cross.model_runtime_metadata", "cross.model_signer"}
COMPONENT = {
    "software.firmware_binding", "crypto.firmware_binding", "model.firmware_binding",
    "software.embedded_runtime_metadata", "crypto.certificate_fingerprint", "model.digest",
}
EXPECTED_MISSES = {
    "14-wrong-runtime-reference", "15-wrong-signer-reference",
    "20-bad-signature-evidence",
}
PRIORITY = ("contradicted", "unverifiable", "verified")
SIGNATURE_RULE = "artifact.packaged_signature"
SIGNATURE_INPUTS = {
    "crypto.firmware_binding", "model.firmware_binding",
    "crypto.certificate_fingerprint", "model.digest",
}


def status(checks):
    states = {item["status"] for item in checks}
    return next(value for value in PRIORITY if value in states)


def component_verifier():
    """Compile the same verifier with only its contiguous cross-rule block removed."""
    source_path = Path(__file__).with_name("verify.py")
    source_bytes = source_path.read_bytes()
    source = source_bytes.decode("utf-8").replace("\r\n", "\n")
    start_marker = "    declared_runtime_ref = property_value(model_claim, RUNTIME_REF)\n"
    end_marker = "    statuses = {item[\"status\"] for item in findings}\n"
    if source.count(start_marker) != 1 or source.count(end_marker) != 1:
        raise ValueError("cross-rule block boundary changed; review ablation before rerunning")
    start = source.index(start_marker)
    end = source.index(end_marker, start)
    removed = source[start:end]
    if (removed.count('record("cross.model_runtime_metadata"') != 1
            or removed.count('record("cross.model_signer"') != 2
            or 'runtime_inputs = ' not in removed or 'signer_inputs = ' not in removed):
        raise ValueError("cross-rule block changed; review ablation before rerunning")
    baseline = ModuleType("component_only_verify")
    baseline.__file__ = str(source_path)
    exec(compile(source[:start] + source[end:], str(source_path), "exec"), baseline.__dict__)
    # Git checkouts may use CRLF or LF; identify the source we actually compile.
    return baseline.verify, hashlib.sha256(source.encode("utf-8")).hexdigest()


def packaged_signature(firmware, component_checks):
    """Check the model signature without reading either cross-BOM reference."""
    verified = {check["rule"] for check in component_checks if check["status"] == "verified"}
    if not SIGNATURE_INPUTS <= verified:
        return "unverifiable"
    sections = elf_sections(firmware)
    if not {CERT_SECTION, MODEL_SECTION, SIGNATURE_SECTION} <= sections.keys():
        return "unverifiable"
    try:
        key = x509.load_der_x509_certificate(sections[CERT_SECTION][1]).public_key()
    except ValueError:
        return "unverifiable"
    if not isinstance(key, Ed25519PublicKey):
        return "unverifiable"
    try:
        key.verify(sections[SIGNATURE_SECTION][1], sections[MODEL_SECTION][1])
    except InvalidSignature:
        return "contradicted"
    return "verified"


def summarize(rows, key):
    positives = [row for row in rows if row["ground_truth"] == "contradicted"]
    negatives = [row for row in rows if row["ground_truth"] != "contradicted"]
    return {
        "contradictions_detected": sum(row[key] == "contradicted" for row in positives),
        "contradictions_total": len(positives),
        "false_alarms": sum(row[key] == "contradicted" for row in negatives),
        "noncontradictions_total": len(negatives),
        "abstentions": sum(row[key] == "unverifiable" for row in rows),
        "verified": sum(row[key] == "verified" for row in rows),
    }


def run(benchmark):
    frozen = json.loads((benchmark / "benchmark.json").read_text(encoding="utf-8"))
    component_verify, source_hash = component_verifier()
    rows = []
    if frozen["total_cases"] != 25 or frozen["matching_rule_sets"] != 25:
        raise ValueError("expected the published 25-case benchmark with matching rule sets")
    for expected in frozen["cases"]:
        name = expected["case"]
        bundle = benchmark / ("variant-int8" if name == "variant-int8" else "cases")
        if name != "variant-int8":
            bundle /= name
        full = verify(bundle)
        only = component_verify(bundle)
        full_rules = {item["rule"] for item in full["checks"]}
        only_rules = {item["rule"] for item in only["checks"]}
        if full_rules != COMPONENT | CROSS or only_rules != COMPONENT:
            raise AssertionError(f"unexpected rule set: {name}")
        if only["checks"] != [item for item in full["checks"] if item["rule"] in COMPONENT]:
            raise AssertionError(f"component rules changed in ablation: {name}")
        if full["status"] != expected["verifier"] or only["status"] != status(only["checks"]):
            raise AssertionError(f"unexpected case status: {name}")
        exceptions = {item["rule"]: item["status"] for item in full["checks"]
                      if item["status"] != "verified"}
        if exceptions != expected["expected_exceptions"]:
            raise AssertionError(f"ground-truth rule mismatch: {name}")
        signature = packaged_signature((bundle / "firmware.elf").read_bytes(), only["checks"])
        artifact_checks = [*only["checks"], {"rule": SIGNATURE_RULE, "status": signature}]
        rows.append({"case": name, "ground_truth": expected["ground_truth"],
                     "full": full["status"], "component_only": only["status"],
                     "artifact_aware": status(artifact_checks), "packaged_signature": signature,
                     "full_exceptions": exceptions,
                     "component_only_exceptions": {
                         item["rule"]: item["status"] for item in only["checks"]
                         if item["status"] != "verified"},
                     "artifact_aware_exceptions": {
                         item["rule"]: item["status"] for item in artifact_checks
                         if item["status"] != "verified"}})
    misses = {row["case"] for row in rows if row["ground_truth"] == "contradicted"
              and row["component_only"] != "contradicted"}
    full_metrics = summarize(rows, "full")
    component_metrics = summarize(rows, "component_only")
    artifact_metrics = summarize(rows, "artifact_aware")
    artifact_misses = {row["case"] for row in rows if row["ground_truth"] == "contradicted"
                       and row["artifact_aware"] != "contradicted"}
    if (len(rows) != 25 or misses != EXPECTED_MISSES
            or (full_metrics["contradictions_detected"], full_metrics["false_alarms"],
                full_metrics["abstentions"]) != (16, 0, 5)
            or (component_metrics["contradictions_detected"], component_metrics["false_alarms"],
                component_metrics["abstentions"]) != (13, 0, 3)):
        raise AssertionError("published ablation result changed; inspect case-level output")
    if (artifact_misses != EXPECTED_MISSES - {"20-bad-signature-evidence"}
            or (artifact_metrics["contradictions_detected"], artifact_metrics["false_alarms"],
                artifact_metrics["abstentions"]) != (14, 0, 4)):
        raise AssertionError("unexpected artifact-aware result; inspect case-level output")
    return {"source_sha256": source_hash, "full": full_metrics,
            "component_only": component_metrics, "misses": sorted(misses),
            "artifact_aware": artifact_metrics, "artifact_aware_misses": sorted(artifact_misses),
            "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark", type=Path, help="output directory from benchmark.py")
    parser.add_argument("--output", type=Path, help="write JSON evidence to this path")
    args = parser.parse_args()
    result = run(args.benchmark)
    data = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(data, encoding="utf-8")
    print(json.dumps({key: result[key] for key in
                      ("source_sha256", "full", "component_only", "artifact_aware",
                       "misses", "artifact_aware_misses")}, indent=2))


if __name__ == "__main__":
    main()
