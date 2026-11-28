# Zephyr native model evidence

The main verifier first uses the dedicated model section when present. For an x86-64 executable with no section named `.safebom.model`, it can check the digest of a unique `g_model` object in read-only, file-backed `.rodata`. The symbol range must agree with one file-backed `PT_LOAD` mapping. The verifier checks declared load intervals and rejects another interval that touches a model page at 4 KiB granularity. This static evidence says which file bytes the ELF declares for that range. Actual process mappings and inference behavior require runtime evidence. Model runtime and signer checks still require dedicated evidence.

Run from the repository root after installing `requirements.txt`.

```sh
python native_zephyr_bundles.py .artifacts/native-zephyr
python verify.py .artifacts/native-zephyr/matching
python verify.py .artifacts/native-zephyr/mismatching
python -m unittest discover -v
python -m unittest discover -s supplemental/zephyr-native-inference -v
```

The generator copies the packaged upstream sample ELF byte for byte. The source artifact was built from the upstream sample and stripped of debug information as part of the recorded build. Both bundles bind all three BOMs to that ELF. Their SBOM and CBOM have empty component lists. The AI-BOMs differ by one model digest character.

| Input | Bundle status | Model digest | CLI exit |
| --- | --- | --- | ---: |
| Matching | `unverifiable` | `verified` | 3 |
| Mismatching | `contradicted` | `contradicted` | 1 |

The native sample has no packaged evidence for the verifier's runtime metadata, certificate fingerprint, model-to-runtime, or model-to-signer checks. The model digest evidence covers 2,488 bytes at file offset 70,280.

The committed [matching](../results/native-zephyr-matching-report.json) and [mismatching](../results/native-zephyr-mismatching-report.json) reports show every rule outcome. They were regenerated from the unchanged ELF and authored BOM fixtures with the commands above.
