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
| `4` | `pipeline_error` | The verifier could not start, exceeded its 120-second time limit, or returned an unexpected result. Inspect `diagnostic`. |

The gate requires a well-formed report with exactly one check for each of the eight supported rules. It derives the aggregate status from the checks, with `contradicted` taking precedence over `unverifiable`, and requires it to agree with the report status and verifier exit code. A profile change requires a corresponding gate update.

The JSON also includes `release_allowed`, `verifier_exit_code`, and the accepted verifier report in `verifier_report`. The report preserves each check's claim, outcome, and evidence. An invalid input or pipeline error leaves `verifier_report` as `null` and includes a diagnostic.

`python -m unittest pipeline.test_gate -v` exercises all four verifier outcomes using the bundled examples, an absent bundle, and the matching Zephyr native case. It also checks that incomplete, duplicate, malformed, and inconsistent reports block the release.
