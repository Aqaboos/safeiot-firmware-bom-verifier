"""Check one software package and one documented certificate in an OpenWrt rootfs."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import ssl
import tarfile


ARCHIVE = "rootfs.tar.gz"
SBOM = "openwrt-25.12.0-x86-64.bom.cdx.json"
MANIFEST = "openwrt-25.12.0-x86-64.manifest"
EXPECTED_INPUTS = {
    ARCHIVE: "28552eed48b5a369bb7ea37cdbede704efe168ba9c5a239fe006f7a0dea3840b",
    SBOM: "44be74b1c336de876a672ad7182ce141007045645056ec0b69465996468c1dea",
    MANIFEST: "8e94ceacc4813814fa5db300ca601e998f535c24bf5f80cfc0b247df27683d0c",
}
APK_DB = "./lib/apk/db/installed"
CA_BUNDLE = "./etc/ssl/certs/ca-certificates.crt"
ISRG_ROOT_X1 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def member(archive, name):
    matches = [entry for entry in archive if entry.name == name]
    if not matches:
        return None
    [entry] = matches
    if not entry.isfile():
        raise ValueError(f"Expected a regular file for {name}")
    return archive.extractfile(entry).read()


def evaluate(inputs, control):
    for name, expected in EXPECTED_INPUTS.items():
        if sha256((inputs / name).read_bytes()) != expected:
            raise ValueError(f"SHA-256 mismatch for {name}")
    sbom = json.loads((inputs / SBOM).read_bytes())
    [declared_version] = [
        component["version"] for component in sbom["components"]
        if component["name"] == "ca-bundle"
    ]
    [manifest_version] = re.findall(
        r"^ca-bundle - (\S+)$", (inputs / MANIFEST).read_text(), re.MULTILINE
    )
    # The image wraps a gzipped tar archive in a second gzip stream.
    inner_archive = gzip.decompress((inputs / ARCHIVE).read_bytes())
    with tarfile.open(fileobj=io.BytesIO(inner_archive), mode="r:gz") as archive:
        installed = member(archive, APK_DB)
        evidence_path = "./etc/ssl/certs/absent.crt" if control == "missing" else CA_BUNDLE
        bundle = member(archive, evidence_path)
    if installed is None:
        raise ValueError("Pinned input lacks the installed package database")
    [record] = [entry for entry in installed.split(b"\n\n") if b"P:ca-bundle" in entry.splitlines()]
    [installed_version] = re.findall(rb"^V:(\S+)$", record, re.MULTILINE)
    installed_version = installed_version.decode("ascii")
    if b"F:etc/ssl/certs\nR:ca-certificates.crt\n" not in record:
        raise ValueError("Installed ca-bundle record does not own the expected certificate path")
    claim_version = "19000101" if control == "mismatch" else declared_version
    claim_digest = ISRG_ROOT_X1[:-1] + "0" if control == "mismatch" else ISRG_ROOT_X1
    software_match = (
        manifest_version == installed_version
        and re.sub(r"-r\d+$", "", installed_version) == claim_version
    )
    return {
        "input_sha256": EXPECTED_INPUTS,
        "local_control": control,
        "software": {
            "status": "verified" if software_match else "contradicted",
            "package": "ca-bundle",
            "sbom_spec_version": sbom["specVersion"],
            "sbom_upstream_version": declared_version,
            "compared_upstream_version": claim_version,
            "publisher_manifest_package_version": manifest_version,
            "installed_package_version": installed_version,
            "installed_db_member": APK_DB,
            "installed_db_sha256": sha256(installed),
        },
        "certificate": check_certificate(bundle, evidence_path, claim_digest),
    }


def check_certificate(bundle, path, claim_digest):
    record = {"claim_der_sha256": claim_digest, "bundle_member": path}
    if bundle is None:
        return {**record, "status": "unverifiable", "reason": "archive member absent"}
    certs = list(re.finditer(
        rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----",
        bundle,
    ))
    if not certs or len(certs) != bundle.count(b"-----BEGIN CERTIFICATE-----"):
        raise ValueError("Malformed or empty CA bundle")
    matched_ranges = [
        list(cert.span()) for cert in certs
        if sha256(ssl.PEM_cert_to_DER_cert(cert.group().decode("ascii"))) == claim_digest
    ]
    return {
        **record,
        "status": "verified" if matched_ranges else "contradicted",
        "bundle_sha256": sha256(bundle),
        "certificates_parsed": len(certs),
        "matched_pem_byte_ranges": matched_ranges,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("--control", choices=("mismatch", "missing"))
    args = parser.parse_args()
    report = evaluate(args.inputs, args.control)
    print(json.dumps(report, indent=2))
    statuses = {report[key]["status"] for key in ("software", "certificate")}
    if "contradicted" in statuses:
        return 1
    return 2 if "unverifiable" in statuses else 0


if __name__ == "__main__":
    raise SystemExit(main())
