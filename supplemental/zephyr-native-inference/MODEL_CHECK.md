# CycloneDX AI-BOM model check for Zephyr native_sim

The checker binds one CycloneDX 1.7 model claim to the exact unmodified Zephyr
v4.3.0 TensorFlow Lite Micro simulator packaged in this directory. The claim
fixtures were authored for this experiment using the published
supplemental hashes. They carry no publisher attestation.

The checker validates the documents with the release's pinned offline CycloneDX
schema, compares the firmware digest to the entire ELF, and finds the unique
defined g_model object in shared read-only .rodata. It requires one overlapping
PT_LOAD memory range and verifies that the entire symbol is backed by file bytes
at the same offset implied by the section and segment. It then compares the model
digest with the digest of those exact bytes. The two fixtures differ only in the
model digest. The ELF is the same in both cases.

From this directory, with Python 3.10 or later:

    python -m pip install -r requirements.txt
    python -B -m unittest -v
    python -B check_model.py zephyr-native.elf matching.aibom.cdx.json
    python -B check_model.py zephyr-native.elf mismatch.aibom.cdx.json

MATCH exits 0. MODEL_HASH_MISMATCH exits 1. UNVERIFIED exits 2 for rejected input,
such as an incorrect firmware digest or ambiguous load mapping. The evidence
`model-check-evidence.json` records both fixture results. The existing `runtime.log` records
the separate simulator inference run, and its supplemental checker records the
upstream source-array comparison.

The adapter is limited to the x86-64 little-endian ET_EXEC layout and static
g_model symbol used by this case. It checks the logical PT_LOAD file mapping
and the TFLite file identifier. Runtime provenance, symbol authenticity,
dynamic loader behavior, FlatBuffer validation, signer trust, complete three-BOM
verification, and physical-board execution are outside this check's scope.
