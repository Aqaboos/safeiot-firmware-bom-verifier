# Use SafeIoT as a release gate

This standalone adapter runs from a SafeIoT checkout. A contribution to the organizer's shared pipeline would place its runnable entry point under `pipeline_harness/<tool-name>/` and document the input bundle, verifier invocation, and JSON decision in `1_analysis_object`, `3_security_analysis`, and `4_analysis_output`, respectively.

Run the gate after building the firmware and exporting the three BOMs. Pass the directory containing `firmware.elf`, `sbom.cdx.json`, `cbom.cdx.json`, and `aibom.cdx.json`.

```sh
python -m pip install -r requirements.txt
python pipeline/gate.py examples/clean > safeiot-gate.json
```

Use the exit code to control the next release step and retain `safeiot-gate.json` on success and failure. Only code `0` allows the release to proceed. The repository's [GitHub Actions workflow](../.github/workflows/ci.yml) shows both the gate and report upload.

| Exit code | JSON `status` | Meaning |
| --- | --- | --- |
| `0` | `verified` | All supported checks verified. |
| `1` | `contradicted` | At least one check contradicted a declaration. Review the affected rules and reported evidence. |
| `2` | `invalid_input` | The verifier rejected the bundle or reported an operational error. Inspect `diagnostic`. |
| `3` | `unverifiable` | The verifier abstained because available evidence did not support all checks. |
| `4` | `pipeline_error` | The verifier could not start or returned an unexpected result. Inspect `diagnostic`. |

The JSON also includes `release_allowed`, `verifier_exit_code`, and the parsed verifier report in `verifier_report` when available. The report preserves each check's claim, outcome, and evidence. When the verifier rejects the bundle, `verifier_report` is `null` and `diagnostic` contains its error message.

`python -m unittest pipeline.test_gate -v` exercises all four verifier outcomes using the bundled examples, an absent bundle, and the matching Zephyr native case. It also checks that an inconsistent verifier response blocks the release.
