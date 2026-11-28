# Preprocessing

The verifier handles input preparation in-process. It parses the ELF to locate byte ranges for the supported checks and validates the three BOMs. It passes parsed declarations and available evidence directly to verification and writes no intermediate artifacts.
