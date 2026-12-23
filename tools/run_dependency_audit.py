"""Generate and gate a CycloneDX SBOM with pip-audit for one environment."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from tools.validate_cyclonedx import validate_and_annotate


def write_manifest_only_sbom(requirements: list[Path], output: Path) -> int:
    """Record exact pins without claiming resolution or vulnerability results."""
    components: dict[str, dict[str, str]] = {}
    for requirement_file in requirements:
        for line_number, raw_line in enumerate(
            requirement_file.read_text(encoding="utf-8").splitlines(), start=1
        ):
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            line = line.split(" --hash", 1)[0].strip()
            try:
                requirement = Requirement(line)
            except InvalidRequirement as exc:
                raise ValueError(
                    f"Cannot inventory {requirement_file}:{line_number}"
                ) from exc
            pins = [item.version for item in requirement.specifier if item.operator == "=="]
            if len(pins) != 1 or len(requirement.specifier) != 1:
                raise ValueError(
                    f"Manifest fallback needs an exact version pin at {requirement_file}:{line_number}"
                )
            name, version = requirement.name, pins[0]
            normalized = canonicalize_name(name)
            reference = (
                f"pkg:pypi/{quote(normalized, safe='-._~')}@{quote(version, safe='-._~')}"
            )
            components[reference] = {
                "type": "library",
                "bom-ref": reference,
                "name": name,
                "version": version,
                "purl": reference,
            }
    if not components:
        raise ValueError("Manifest-only SBOM would contain no exact pinned components")
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "components": list(components.values()),
        "metadata": {
            "properties": [
                {
                    "name": "org.cybershield:audit-status",
                    "value": "RESOLUTION_FAILED",
                },
                {
                    "name": "org.cybershield:inventory-mode",
                    "value": "manifest-only-no-graph",
                },
            ]
        },
    }
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return len(components)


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
    try:
        audit = subprocess.run(command, check=False)
        audit_code = audit.returncode
    except OSError as exc:
        print(f"Could not start pip-audit: {type(exc).__name__}", file=sys.stderr)
        audit_code = 2
    if output.is_file() and output.stat().st_size:
        status = "CLEAN" if audit_code == 0 else "VULNERABILITIES_FOUND" if audit_code == 1 else "FAILED"
        validate_and_annotate(
            output,
            environment=args.environment,
            commit=args.commit,
            audit_status=status,
            inventory_mode="resolved-transitive",
        )
    elif args.require_hashes:
        try:
            count = write_manifest_only_sbom(args.requirements, output)
            validate_and_annotate(
                output,
                environment=args.environment,
                commit=args.commit,
                audit_status="RESOLUTION_FAILED",
                inventory_mode="manifest-only-no-graph",
            )
        except (OSError, ValueError) as exc:
            print(f"pip-audit did not produce {output}: {exc}", file=sys.stderr)
            return audit_code or 2
        print(
            f"Manifest-only CycloneDX created with {count} exact pins; "
            "dependency graph and vulnerability status are unavailable",
            file=sys.stderr,
        )
        return audit_code or 2
    else:
        print(f"pip-audit did not produce {output}", file=sys.stderr)
        return audit_code or 2
    print(f"Audit exit status for {args.environment}: {audit_code}")
    return audit_code


if __name__ == "__main__":
    raise SystemExit(main())
