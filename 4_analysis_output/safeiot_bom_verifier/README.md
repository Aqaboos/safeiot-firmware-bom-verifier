# Analysis output

[Mixed-release decision](mixed-release-decision.json) records a blocked release. The fixture has three verified firmware bindings, three contradicted asset claims, and two unverifiable cross-BOM links. The decision includes the underlying evidence and returns exit code `1`.

Run the following command from the checkout root after installing the [harness dependencies](../../pipeline_harness/safeiot_bom_verifier/README.md).

```sh
python pipeline_harness/safeiot_bom_verifier/run.py examples/mixed-release > safeiot-gate.json
```
