"""Evaluate frozen, controlled claim mutations against two published baselines."""

import argparse
import hashlib
import json
import shutil
import time
from pathlib import Path

from fixtures import build_fixture, digest_entry, run_linux, write_json
from schema import official_validator
from verify import FILES, RUNTIME_REF, SIGNER_REF, declared_hash, read_bom, sha256, verify


FIRMWARE = "firmware.elf"
WRONG_DIGEST = "f" * 64

# Primary ground truth comes from the deliberate edits here, independent of the
# comparison engine. Unchanged rules must all verify unless listed.
CASES = {
    "01-clean": ({}, {}),
    "02-clean-upper-digest": ({"model": ("digest_case",)}, {}),
    "03-clean-renamed-runtime-ref": ({"software": ("rename_ref",), "model": ("rename_runtime_ref",)}, {}),
    "04-software-wrong-subject": ({"software": ("wrong_subject",)}, {
        "software.firmware_binding": "contradicted", "cross.model_runtime_metadata": "unverifiable"}),
    "05-crypto-wrong-subject": ({"crypto": ("wrong_subject",)}, {
        "crypto.firmware_binding": "contradicted", "cross.model_signer": "unverifiable"}),
    "06-model-wrong-subject": ({"model": ("wrong_subject",)}, {
        "model.firmware_binding": "contradicted", "cross.model_runtime_metadata": "unverifiable",
        "cross.model_signer": "unverifiable"}),
    "07-runtime-wrong-version": ({"software": ("wrong_version",)}, {
        "software.embedded_runtime_metadata": "contradicted", "cross.model_runtime_metadata": "unverifiable"}),
    "08-runtime-wrong-name": ({"software": ("wrong_name",)}, {
        "software.embedded_runtime_metadata": "contradicted", "cross.model_runtime_metadata": "unverifiable"}),
    "09-runtime-omitted": ({"software": ("omit_component",)}, {
        "software.embedded_runtime_metadata": "contradicted", "cross.model_runtime_metadata": "unverifiable"}),
    "10-certificate-wrong-digest": ({"crypto": ("wrong_digest",)}, {
        "crypto.certificate_fingerprint": "contradicted", "cross.model_signer": "unverifiable"}),
    "11-certificate-omitted": ({"crypto": ("omit_component",)}, {
        "crypto.certificate_fingerprint": "contradicted", "cross.model_signer": "unverifiable"}),
    "12-model-wrong-digest": ({"model": ("wrong_digest",)}, {
        "model.digest": "contradicted", "cross.model_runtime_metadata": "unverifiable",
        "cross.model_signer": "unverifiable"}),
    "13-model-omitted": ({"model": ("omit_component",)}, {
        "model.digest": "contradicted", "cross.model_runtime_metadata": "unverifiable",
        "cross.model_signer": "unverifiable"}),
    "14-wrong-runtime-reference": ({"model": ("wrong_runtime_ref",)}, {
        "cross.model_runtime_metadata": "contradicted"}),
    "15-wrong-signer-reference": ({"model": ("wrong_signer_ref",)}, {
        "cross.model_signer": "contradicted"}),
    "16-missing-runtime-reference": ({"model": ("omit_runtime_ref",)}, {
        "cross.model_runtime_metadata": "unverifiable"}),
    "17-missing-certificate-digest": ({"crypto": ("omit_digest",)}, {
        "crypto.certificate_fingerprint": "unverifiable", "cross.model_signer": "unverifiable"}),
    "18-missing-subject-digest": ({"model": ("omit_subject_digest",)}, {
        "model.firmware_binding": "unverifiable", "cross.model_runtime_metadata": "unverifiable",
        "cross.model_signer": "unverifiable"}),
    "19-missing-signature-evidence": ({"firmware": ("remove_signature",)}, {
        "cross.model_signer": "unverifiable"}),
    "20-bad-signature-evidence": ({"firmware": ("damage_signature",)}, {
        "cross.model_signer": "contradicted"}),
    "21-missing-runtime-evidence": ({"firmware": ("remove_runtime",)}, {
        "software.embedded_runtime_metadata": "unverifiable", "cross.model_runtime_metadata": "unverifiable"}),
    "22-multiple-claims": ({"software": ("wrong_version",), "crypto": ("wrong_digest",),
                            "model": ("wrong_digest",)}, {
        "software.embedded_runtime_metadata": "contradicted", "crypto.certificate_fingerprint": "contradicted",
        "model.digest": "contradicted", "cross.model_runtime_metadata": "unverifiable",
        "cross.model_signer": "unverifiable"}),
}


def mutate_bom(document, operation):
    target = document["metadata"]["component"]
    component = document["components"][0]
    match operation:
        case "wrong_subject":
            target["hashes"] = digest_entry(WRONG_DIGEST)
        case "omit_subject_digest":
            target.pop("hashes")
        case "wrong_digest":
            component["hashes"] = digest_entry(WRONG_DIGEST)
        case "digest_case":
            component["hashes"][0]["content"] = component["hashes"][0]["content"].upper()
        case "omit_digest":
            component.pop("hashes")
        case "wrong_version":
            component["version"] = "2.0.0"
        case "wrong_name":
            component["name"] = "fixture-other-library"
        case "rename_ref":
            component["bom-ref"] = "urn:safeiot:alternate:runtime"
        case "omit_component":
            document["components"].clear()
        case "wrong_runtime_ref" | "rename_runtime_ref" | "omit_runtime_ref" | "wrong_signer_ref":
            name = SIGNER_REF if operation == "wrong_signer_ref" else RUNTIME_REF
            entry = next(item for item in component["properties"] if item["name"] == name)
            if operation == "omit_runtime_ref":
                component["properties"].remove(entry)
            else:
                entry["value"] = "urn:safeiot:alternate:runtime"
        case _:
            raise ValueError(f"Unknown mutation {operation}")


def build_case(directory, golden, mutations):
    directory.mkdir(parents=True, exist_ok=True)
    for filename in [FIRMWARE, *FILES.values()]:
        shutil.copyfile(golden / filename, directory / filename)
    operation = mutations.get("firmware", (None,))[0]
    if operation == "damage_signature":
        (directory / "signature.invalid").write_bytes(bytes(64))
        run_linux(["objcopy", "--update-section", ".safebom.signature=signature.invalid", FIRMWARE], directory)
        (directory / "signature.invalid").unlink()
    elif operation in {"remove_signature", "remove_runtime"}:
        selected = ".safebom.signature" if operation == "remove_signature" else ".safebom.runtime"
        run_linux(["objcopy", "--remove-section", selected, FIRMWARE], directory)
    for kind, filename in FILES.items():
        document = read_bom(directory / filename)
        if operation:
            document["metadata"]["component"]["hashes"] = digest_entry(sha256((directory / FIRMWARE).read_bytes()))
        for mutation in mutations.get(kind, ()):
            mutate_bom(document, mutation)
        write_json(directory / filename, document)


def binary_metrics(cases, method):
    matrix = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for case in cases:
        actual = case["ground_truth"] == "contradicted"
        predicted = case[method] == "contradicted"
        matrix[("t" if actual == predicted else "f") + ("p" if predicted else "n")] += 1
    tp, fp, fn, tn = (matrix[key] for key in ("tp", "fp", "fn", "tn"))
    outcomes = {status: sum(case[method] == status for case in cases)
                for status in ("verified", "contradicted", "unverifiable")}
    return {**matrix, "outcomes": outcomes, "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None}


def overall(values):
    return next((status for status in ("contradicted", "unverifiable") if status in values), "verified")


def release_swap_cases(output, golden, model_path):
    int8 = output / "variant-int8"
    build_fixture(int8, model_path, variant="int8")
    stale = output / "cases" / "23-stale-aibom-from-other-build"
    build_case(stale, int8, {})
    shutil.copyfile(golden / FILES["model"], stale / FILES["model"])
    rebound = output / "cases" / "24-other-build-declarations-rebound"
    build_case(rebound, int8, {})
    for filename in FILES.values():
        document = read_bom(golden / filename)
        document["metadata"]["component"]["hashes"] = digest_entry(sha256((int8 / FIRMWARE).read_bytes()))
        write_json(rebound / filename, document)
    return (
        (int8, {}),
        (stale, {"model.firmware_binding": "contradicted", "model.digest": "contradicted",
                 "cross.model_runtime_metadata": "unverifiable", "cross.model_signer": "unverifiable"}),
        (rebound, {"software.embedded_runtime_metadata": "contradicted",
                   "crypto.certificate_fingerprint": "contradicted", "model.digest": "contradicted",
                   "cross.model_runtime_metadata": "unverifiable", "cross.model_signer": "unverifiable"}),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--model", type=Path)
    parser.add_argument("--int8-model", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    golden = output / "golden"
    build_fixture(golden, args.model)
    validator = official_validator()
    cases = []
    for name, (mutations, expected) in CASES.items():
        directory = output / "cases" / name
        build_case(directory, golden, mutations)
        cases.append((directory, expected))
    cases.extend(release_swap_cases(output, golden, args.int8_model))
    rows = []
    correct = 0
    for directory, expected in cases:
        started = time.perf_counter()
        result = verify(directory)
        duration = (time.perf_counter() - started) * 1000
        documents = [read_bom(directory / filename) for filename in FILES.values()]
        valid = all(validator.is_valid(document) for document in documents)
        observed = {check["rule"]: check["status"] for check in result["checks"] if check["status"] != "verified"}
        correct += int(observed == expected)
        digests = [declared_hash(document["metadata"]["component"]) for document in documents]
        independent_digest = hashlib.sha256((directory / FIRMWARE).read_bytes()).hexdigest()
        digest_comparison = ["unverifiable" if digest is None else
                             ("verified" if digest == independent_digest else "contradicted")
                             for digest in digests]
        rows.append({"case": directory.name, "ground_truth": overall(expected.values()),
                     "verifier": result["status"], "schema_only": "verified" if valid else "contradicted",
                     "digest_only": overall(digest_comparison), "runtime_ms": round(duration, 3),
                     "expected_exceptions": expected, "actual_exceptions": observed})
        write_json(directory / "verification.json", result)
    metrics = {key: binary_metrics(rows, key) for key in ("verifier", "schema_only", "digest_only")}
    write_json(output / "benchmark.json", {"cases": rows, "metrics": metrics,
               "matching_rule_sets": correct, "total_cases": len(rows)})
    print(json.dumps({"metrics": metrics, "matching_rule_sets": correct, "total_cases": len(rows)}, indent=2))
    return int(correct != len(rows))


if __name__ == "__main__":
    raise SystemExit(main())
