"""Generate and gate a CycloneDX SBOM with pip-audit for one environment."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from tools.validate_cyclonedx import validate_and_annotate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--require-hashes", action="store_true")
    parser.add_argument("--requirements", action="append", type=Path, default=[])
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    output = args.output_dir / f"{args.environment}.cdx.json"
    command = [sys.executable, "-m", "pip_audit"]
    for requirement in args.requirements:
        command.extend(("--requirement", str(requirement)))
    if args.require_hashes:
        command.append("--require-hashes")
    command.extend(("--format", "cyclonedx-json", "--output", str(output)))
    audit = subprocess.run(command, check=False)
    if output.is_file() and output.stat().st_size:
        validate_and_annotate(output, environment=args.environment, commit=args.commit)
    else:
        print(f"pip-audit did not produce {output}", file=sys.stderr)
        return audit.returncode or 2
    print(f"Audit exit status for {args.environment}: {audit.returncode}")
    return audit.returncode


if __name__ == "__main__":
    raise SystemExit(main())
