"""Run the existing SafeIoT release gate from this checkout."""

from pathlib import Path
import runpy


if __name__ == "__main__":
    gate = Path(__file__).resolve().parents[2] / "pipeline" / "gate.py"
    runpy.run_path(str(gate), run_name="__main__")
