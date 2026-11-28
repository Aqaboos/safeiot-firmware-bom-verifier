# Security analysis

The [verifier](../../verify.py) compares the BOM claims with static ELF evidence and returns an aggregate status and the evidence for each of the [eight supported checks](../../README.md#supported-evidence). The [release gate](../../pipeline/gate.py) validates that report and permits release only when every supported check verifies.
