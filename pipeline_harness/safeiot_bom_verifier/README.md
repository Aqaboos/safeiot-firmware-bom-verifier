# SafeIoT BOM verifier harness

This private-checkout handoff follows the stage layout described in the [SafeIoT contribution guide](https://github.com/systemsecurity-uiuc/safeiot-supply-chain-pipeline#contribution-guidelines).

From the checkout root with Python 3.10 or later, install the pinned dependencies and run the clean fixture.

```sh
python -m pip install -r requirements.txt
python pipeline_harness/safeiot_bom_verifier/run.py examples/clean
```

Pass any bundle directory in place of `examples/clean`. The harness runs the existing release gate, prints one JSON decision to standard output, and exits with the [gate's status code](../../pipeline/README.md). Only exit code `0` permits release. The clean fixture uses checked-in inputs and runs offline after dependency installation.

1. [Analysis object](../../1_analysis_object/safeiot_bom_verifier/README.md) describes the ELF and BOM inputs.
2. [Preprocessing](../../2_preprocess/safeiot_bom_verifier/README.md) explains the in-process evidence extraction.
3. [Security analysis](../../3_security_analysis/safeiot_bom_verifier/README.md) describes the verifier and gate.
4. [Analysis output](../../4_analysis_output/safeiot_bom_verifier/README.md) contains a reproducible example of a blocked release.
