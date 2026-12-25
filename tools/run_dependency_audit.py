"""Run pip-audit and persist its result without losing security failures."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote


def write_manifest_only_sbom(requirements: list[Path], output: Path) -> int:
    """Record exact pins without claiming resolution or vulnerability results."""
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.utils import canonicalize_name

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
            pins = [
                item.version for item in requirement.specifier if item.operator == "=="
            ]
            if len(pins) != 1 or len(requirement.specifier) != 1:
                raise ValueError(
                    f"Manifest fallback needs an exact version pin at {requirement_file}:{line_number}"
                )
            name, version = requirement.name, pins[0]
            normalized = canonicalize_name(name)
            reference = f"pkg:pypi/{quote(normalized, safe='-._~')}@{quote(version, safe='-._~')}"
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


def _write_json(path: Path, document: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.tmp")
    temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _read_vulnerability_ids(path: Path) -> tuple[list[str], str | None]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return [], f"CycloneDX output cannot be read: {type(exc).__name__}"
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        return [], "pip-audit output is not a CycloneDX object"
    vulnerabilities = document.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        return [], "CycloneDX vulnerabilities field is not an array"
    if any(
        not isinstance(item, dict) or not isinstance(item.get("id"), str)
        for item in vulnerabilities
    ):
        return [], "CycloneDX contains a malformed vulnerability entry"
    return sorted({item["id"] for item in vulnerabilities}), None


def _text_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _has_audit_error(log: str) -> bool:
    normalized = log.casefold()
    return any(
        marker in normalized
        for marker in (
            "dependency collection failed",
            "failed to collect",
            "could not collect",
            "dependency resolution failed",
            "resolution failed",
            "no matching distribution found",
            "could not find a version that satisfies",
            "traceback (most recent call last)",
            "error:",
            "exception:",
        )
    )


def run_dependency_audit(
    *,
    environment: str,
    requirements: list[Path],
    output_dir: Path,
    result_path: Path,
    commit: str,
    require_hashes: bool = False,
    timeout_seconds: int = 1200,
) -> dict[str, object]:
    """Execute pip-audit and capture its code, SBOM, and findings for later steps.

    A vulnerability is a completed scan with a negative security result. This
    collector exits successfully after recording that result so report upload
    and the separate final policy gate can still run.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    sbom_path = output_dir / f"{environment}.cdx.json"
    audit_log_path = output_dir / f"{environment}-pip-audit.log"
    audit_result_path = result_path
    audit_result_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        sbom_path.unlink()
    except FileNotFoundError:
        pass

    command = [sys.executable, "-m", "pip_audit"]
    for requirement in requirements:
        command.extend(("--requirement", str(requirement)))
    if require_hashes:
        command.append("--require-hashes")
    command.append("--strict")
    command.extend(("--format", "cyclonedx-json", "--output", str(sbom_path)))

    exit_code: int | None = None
    execution_error: str | None = None
    stdout = ""
    stderr = ""
    try:
        completed = subprocess.run(
            command,
            check=False,
            timeout=timeout_seconds,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        exit_code = completed.returncode
        stdout = _text_output(completed.stdout)
        stderr = _text_output(completed.stderr)
    except subprocess.TimeoutExpired as exc:
        execution_error = f"pip-audit timed out after {timeout_seconds} seconds"
        stdout = _text_output(exc.stdout)
        stderr = _text_output(exc.stderr)
    except OSError as exc:
        execution_error = f"Could not start pip-audit: {type(exc).__name__}"

    audit_log = f"[stdout]\n{stdout}\n[stderr]\n{stderr}"
    audit_log_path.write_text(audit_log, encoding="utf-8")
    if stdout:
        print(stdout, end="")
    if stderr:
        print(stderr, end="", file=sys.stderr)
    audit_log_sha256 = hashlib.sha256(audit_log_path.read_bytes()).hexdigest()

    sbom_generated = sbom_path.is_file() and sbom_path.stat().st_size > 0
    inventory_mode = "resolved-transitive" if sbom_generated else None
    fallback_detail: str | None = None
    if not sbom_generated and require_hashes:
        try:
            count = write_manifest_only_sbom(requirements, sbom_path)
            sbom_generated = True
            inventory_mode = "manifest-only-no-graph"
            fallback_detail = f"Manifest-only SBOM contains {count} exact pins; no resolved graph is available"
        except (ImportError, OSError, ValueError) as exc:
            fallback_detail = (
                f"Manifest-only SBOM could not be generated: {type(exc).__name__}"
            )

    vulnerability_ids: list[str] = []
    parse_error: str | None = None
    raw_sha256: str | None = None
    if sbom_generated:
        vulnerability_ids, parse_error = _read_vulnerability_ids(sbom_path)
        raw_sha256 = hashlib.sha256(sbom_path.read_bytes()).hexdigest()

    has_tool_error = _has_audit_error(audit_log)
    if execution_error or parse_error or exit_code is None or has_tool_error:
        audit_status = "AUDIT_ERROR"
        if execution_error:
            detail = execution_error
        elif parse_error:
            detail = parse_error
        elif has_tool_error:
            detail = (
                "pip-audit output indicates a dependency collection or resolution error"
            )
        else:
            detail = "pip-audit did not return an exit code"
    elif vulnerability_ids:
        audit_status = "VULNERABILITIES_FOUND"
        detail = f"pip-audit recorded {len(vulnerability_ids)} known vulnerability identifier(s)"
    elif exit_code == 0:
        audit_status = "PASS"
        detail = "pip-audit completed without known vulnerabilities"
    else:
        audit_status = "AUDIT_ERROR"
        detail = (
            f"pip-audit returned {exit_code} without a usable vulnerability finding"
        )

    if not sbom_generated:
        sbom_status = "MISSING"
    elif inventory_mode == "manifest-only-no-graph":
        sbom_status = "MANIFEST_ONLY"
    else:
        sbom_status = "UNVALIDATED"

    result: dict[str, object] = {
        "schema_version": 1,
        "environment": environment,
        "commit": commit,
        "audit": {
            "tool": "pip-audit",
            "status": audit_status,
            "exit_code": exit_code,
            "command": ["python", "-m", "pip_audit", *command[3:]],
            "vulnerability_ids": vulnerability_ids,
            "detail": detail,
            "log_path": audit_log_path.name,
            "log_sha256": audit_log_sha256,
        },
        "sbom": {
            "path": sbom_path.name,
            "generated": sbom_generated,
            "status": sbom_status,
            "format": "CycloneDX" if sbom_generated else None,
            "inventory_mode": inventory_mode,
            "raw_sha256": raw_sha256,
            "detail": fallback_detail,
        },
    }
    _write_json(audit_result_path, result)
    print(json.dumps(result, indent=2))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--result-output", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--require-hashes", action="store_true")
    parser.add_argument("--requirements", action="append", type=Path, default=[])
    parser.add_argument("--timeout-seconds", type=int, default=1200)
    args = parser.parse_args()
    run_dependency_audit(
        environment=args.environment,
        requirements=args.requirements,
        output_dir=args.output_dir,
        result_path=args.result_output,
        commit=args.commit,
        require_hashes=args.require_hashes,
        timeout_seconds=args.timeout_seconds,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
