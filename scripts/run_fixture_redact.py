#!/usr/bin/env python3
"""Run full fixture redaction and write results to a timestamped directory."""

from datetime import datetime
from pathlib import Path
import subprocess
import sys


def main() -> int:
    root_dir = Path(__file__).resolve().parents[1]
    python_bin = Path("/Users/cjw/.virtualenvs/sec_doc/bin/python")
    if not python_bin.exists():
        python_bin = Path(sys.executable)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = root_dir / "tests" / "manual_runs" / timestamp
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"Python: {python_bin}")
    print(f"Output: {output_dir}")

    command = [
        str(python_bin),
        "main.py",
        "redact",
        "tests/fixtures",
        "-o",
        str(output_dir),
        "-r",
        "-s",
        "mask",
        "-v",
    ]
    completed = subprocess.run(command, cwd=root_dir)
    if completed.returncode != 0:
        return completed.returncode

    reports = sorted(output_dir.glob("report_*.json"))
    print("\nDone.")
    if reports:
        print(f"Report: {reports[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
