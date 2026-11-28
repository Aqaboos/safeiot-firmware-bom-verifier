# Extending the verifier

The current implementation is a deliberately narrow profile, not a general
firmware scanner. It reads one `firmware.elf` and three CycloneDX 1.7 JSON
files named `sbom.cdx.json`, `cbom.cdx.json`, and `aibom.cdx.json`. See
[`examples/clean`](../examples/clean) for a complete input bundle and
[`verify.py`](../verify.py) for the implemented checks. The steps below show
where to make and test an extension; they do not imply that other formats or
devices are already supported.

## Add a device or firmware image

1. Identify the actual release artifact and its independently known build
   provenance. Record the board, toolchain, source revision, image hash, and
   whether the image was executed. Never treat a test certificate as a trusted
   production signer.
2. For another ELF build, place the model bytes, DER certificate, Ed25519
   signature of the exact model bytes, and UTF-8 runtime descriptor into
   allocated, file-backed sections named `.safebom.model`, `.safebom.cert`,
   `.safebom.signature`, and `.safebom.runtime`. The runtime descriptor is a
   JSON object with nonempty string `name` and `version` fields. The example
   [Zephyr build](../zephyr_case/README.md) shows the linker integration.
3. Use an unmodified ELF executable with section headers. `elf_sections()`
   presently accepts little-endian x86-64 ELF64 and ARM ELF32 executables.
   It exposes a section only when its file bytes map unambiguously into one
   `PT_LOAD` segment. If a device uses another image format, add a separate
   bounded parser that returns the same `(file_offset, bytes)` evidence for
   each supported asset; keep unknown, compressed, encrypted, or ambiguous
   mappings `unverifiable`.
4. Write the three BOMs against the *final* firmware hash. Each BOM's
   `metadata.component` is a `firmware` component with exactly one SHA-256
   hash of `firmware.elf`. The SBOM contains one controlled `library` with
   the embedded runtime name, version, and `bom-ref`. The CBOM contains one
   controlled `cryptographic-asset` with `cryptoProperties.assetType` set to
   `certificate`, the DER certificate's SHA-256 hash, and a `bom-ref`. The
   AI-BOM contains one controlled `machine-learning-model` with the exact
   model-byte SHA-256 and properties `safeiot:runtime:ref` and
   `safeiot:signer:ref` pointing to those two `bom-ref` values. These property
   names and section names are this project's profile, not required
   CycloneDX fields.
5. Run `python verify.py <bundle>` and inspect every `checks` entry, including
   its evidence offset, length, and digest. A wholly `verified` report proves
   consistency with this supplied artifact under the profile, not vendor
   origin, runtime execution, model behavior, or signer trust.

## Add a BOM format or version

`read_bom()` and `schema.py` currently require CycloneDX 1.7 JSON and the
bundled official schemas. To accept another source format, validate it with
that format's published schema, reject duplicate or ambiguous identifiers,
then normalize its subject hash and controlled software, certificate, and
model claims into an internal representation. Keep the original source
filename, field path, and claim in each report. Extend `FILES`, `read_bom()`,
`claim()`, and the report's `declaration` mapping only after the normalized
values preserve the current rule meanings. Add a known-good and a malformed
input test for the new parser. Do not relabel a missing claim as verified.

## Add a verification rule

Add a rule in `verify()` with an explicit claim source, observed artifact
source, prerequisite statuses, and a stable rule name. Use `record()` or
`compare()` so the JSON report contains `claim`, `observed`, `status`,
`evidence`, and `declaration`. Record a contradiction only when available,
unambiguous artifact evidence conflicts with the claim. Return
`unverifiable` when evidence is absent or a prerequisite already failed. For
a signature rule, say whether it checks only packaged consistency or an
independent trust anchor. Add unit tests for agreement, one-byte mismatch,
missing claim, missing evidence, and ambiguous mapping. A rule change must
not silently alter the meaning of existing rules.

## Add a labeled benchmark case

`benchmark.py` keeps the deliberate edit and expected *rule-level* outcomes
in `CASES`, apart from `verify()`. Add an independently described edit to
`CASES` and, if needed, `mutate_bom()` or `build_case()`. Mark every expected
non-verified rule, including dependent links that become `unverifiable`.
Give the case a stable identifier, retain a clean control, and record whether
the change was a contradiction or an evidence-poor case. If the new device
has independent ground truth, record its provenance separately; do not use
the verifier's own output to label it. Run:

~~~sh
python -m unittest -v
python benchmark.py .artifacts/benchmark
python audit.py .artifacts/benchmark/golden .artifacts/benchmark/variant-int8
~~~

The benchmark writes per-case inputs and `benchmark.json` with expected and
observed outcomes. The `audit.py` check uses GNU objcopy and OpenSSL as
independent reference tools. Inspect false alarms and abstentions as well as
detected contradictions. A new case does not establish performance on a
broader firmware population.

## CI behavior

`verify.py` exits `0` for verified, `1` for contradicted, `2` for invalid
input or an operational error, and `3` for unverifiable. Keep the JSON report
as a build artifact. Treat code `3` as a review queue, not a clean pass.
