"""Write audit, CycloneDX, policy, and mitigation outcomes for one CI job."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

SUPPORTED_SPEC_VERSIONS = {"1.4", "1.5", "1.6", "1.7"}


def _properties(document: dict[str, Any]) -> dict[str, str]:
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        return {}
    properties = metadata.get("properties")
    if not isinstance(properties, list):
        return {}
    return {
        item["name"]: item["value"]
        for item in properties
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("value"), str)
    }


def _read_audit_result(
    path: Path, environment: str, commit: str
) -> tuple[str, int | None, list[str], str]:
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "NOT_RUN", None, [], "Audit result file is missing"
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return "AUDIT_ERROR", None, [], f"Audit result file is unreadable: {type(exc).__name__}"
    if (
        not isinstance(result, dict)
        or result.get("schema_version") != 1
        or result.get("environment") != environment
        or result.get("commit") != commit
    ):
        return "AUDIT_ERROR", None, [], "Audit result structure or provenance is invalid"
    audit = result.get("audit")
    if not isinstance(audit, dict):
        return "AUDIT_ERROR", None, [], "Audit result has no audit object"
    status = audit.get("status")
    if status not in {"PASS", "VULNERABILITIES_FOUND", "AUDIT_ERROR"}:
        return "AUDIT_ERROR", None, [], "Audit result has an unknown status"
    exit_code = audit.get("exit_code")
    if exit_code is not None and (not isinstance(exit_code, int) or isinstance(exit_code, bool)):
        return "AUDIT_ERROR", None, [], "Audit result has an invalid exit code"
    vulnerability_ids = audit.get("vulnerability_ids", [])
    if not isinstance(vulnerability_ids, list) or any(
        not isinstance(item, str) or not item for item in vulnerability_ids
    ):
        return "AUDIT_ERROR", exit_code, [], "Audit result has invalid vulnerability identifiers"
    detail = audit.get("detail")
    if not isinstance(detail, str):
        detail = "Audit completed without a detail message"
    return status, exit_code, sorted(set(vulnerability_ids)), detail


def _read_sbom(
    path: Path, environment: str, commit: str
) -> tuple[str, list[str], str, str | None]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return "SBOM_ERROR", [], f"SBOM file is missing or invalid JSON: {type(exc).__name__}", None
    if not isinstance(document, dict):
        return "SBOM_ERROR", [], "SBOM root is not an object", None
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") not in SUPPORTED_SPEC_VERSIONS:
        return "SBOM_ERROR", [], "SBOM format or specification version is unsupported", None

    vulnerabilities = document.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        return "SBOM_ERROR", [], "SBOM vulnerabilities field is malformed", None
    if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in vulnerabilities):
        return "SBOM_ERROR", [], "SBOM contains a malformed vulnerability entry", None
    vulnerability_ids = sorted({item["id"] for item in vulnerabilities})

    components = document.get("components")
    if not isinstance(components, list) or not components:
        return "SBOM_INCOMPLETE", vulnerability_ids, "SBOM has no complete component inventory", None
    properties = _properties(document)
    if (
        properties.get("org.cybershield:environment") != environment
        or properties.get("org.cybershield:source-commit") != commit
    ):
        return "SBOM_INCOMPLETE", vulnerability_ids, "SBOM environment or commit provenance is missing", None
    if properties.get("org.cybershield:inventory-mode") != "resolved-transitive":
        return "SBOM_INCOMPLETE", vulnerability_ids, "SBOM does not contain a resolved transitive graph", None

    references: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            return "SBOM_ERROR", vulnerability_ids, "SBOM contains a non-object component", None
        values = (component.get("name"), component.get("version"), component.get("bom-ref"))
        if not all(isinstance(value, str) and value for value in values):
            return "SBOM_ERROR", vulnerability_ids, "SBOM component is missing required fields", None
        if component["bom-ref"] in references:
            return "SBOM_ERROR", vulnerability_ids, "SBOM has duplicate component references", None
        references.add(component["bom-ref"])

    dependencies = document.get("dependencies", [])
    if not isinstance(dependencies, list):
        return "SBOM_ERROR", vulnerability_ids, "SBOM dependency graph is malformed", None
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            return "SBOM_ERROR", vulnerability_ids, "SBOM has a malformed dependency entry", None
        reference = dependency.get("ref")
        targets = dependency.get("dependsOn", [])
        if (
            not isinstance(reference, str)
            or reference not in references
            or not isinstance(targets, list)
            or any(not isinstance(target, str) or target not in references for target in targets)
        ):
            return "SBOM_ERROR", vulnerability_ids, "SBOM dependency graph references a missing component", None

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return "COMPLETE", vulnerability_ids, "Resolved CycloneDX inventory and provenance verified", digest


def build_status(
    *,
    environment: str,
    commit: str,
    audit_result: Path,
    sbom: Path,
    audit_step_outcome: str,
    validation_step_outcome: str,
    installation_step_outcome: str,
) -> dict[str, Any]:
    audit_status, exit_code, audit_vulnerability_ids, audit_detail = _read_audit_result(
        audit_result, environment, commit
    )
    sbom_status, sbom_vulnerability_ids, sbom_detail, sbom_sha256 = _read_sbom(
        sbom, environment, commit
    )
    vulnerability_ids = sorted(set(audit_vulnerability_ids) | set(sbom_vulnerability_ids))
    if audit_status == "AUDIT_ERROR":
        reported_audit_status = "AUDIT_ERROR"
    elif vulnerability_ids:
        reported_audit_status = "VULNERABILITIES_FOUND"
    else:
        reported_audit_status = audit_status
    if audit_step_outcome in {"failure", "cancelled", "timed_out"} and reported_audit_status in {
        "PASS",
        "NOT_RUN",
    }:
        reported_audit_status = "AUDIT_ERROR"
        audit_detail = f"Audit collector step outcome was {audit_step_outcome}"
    if audit_step_outcome == "success" and audit_status in {
        "PASS",
        "VULNERABILITIES_FOUND",
    }:
        tool_execution_status = "COMPLETED"
    elif audit_step_outcome in {"skipped", "unknown"}:
        tool_execution_status = "NOT_RUN"
    else:
        tool_execution_status = "ERROR"
    if validation_step_outcome != "success":
        sbom_status = "SBOM_ERROR"
        sbom_detail = f"SBOM validation step outcome was {validation_step_outcome}"
        sbom_sha256 = None

    is_training = environment.endswith("-training")
    if not is_training:
        installation_status = "NOT_APPLICABLE"
        mitigation_status = "NOT_APPLICABLE"
    elif installation_step_outcome == "success":
        installation_status = "PASS"
        mitigation_status = "NOT_VERIFIED"
    elif installation_step_outcome == "failure":
        installation_status = "FAIL"
        mitigation_status = "NOT_VERIFIED"
    else:
        installation_status = "NOT_RUN"
        mitigation_status = "NOT_VERIFIED"

    blockers: list[str] = []
    if reported_audit_status != "PASS":
        blockers.append(f"dependency audit status is {reported_audit_status}")
    if sbom_status != "COMPLETE":
        blockers.append(f"SBOM status is {sbom_status}")
    if is_training and installation_status != "PASS":
        blockers.append(f"training installation status is {installation_status}")

    return {
        "schema_version": 1,
        "environment": environment,
        "commit": commit,
        "audit": {
            "status": reported_audit_status,
            "tool_execution_status": tool_execution_status,
            "tool": "pip-audit",
            "exit_code": exit_code,
            "collector_step_outcome": audit_step_outcome,
            "vulnerability_ids": vulnerability_ids,
            "detail": audit_detail,
        },
        "sbom": {
            "status": sbom_status,
            "format": "CycloneDX",
            "path": sbom.name,
            "validation_step_outcome": validation_step_outcome,
            "sha256": sbom_sha256,
            "detail": sbom_detail,
        },
        "installation": {
            "status": installation_status,
            "workflow_step_outcome": installation_step_outcome,
        },
        "policy": {
            "status": "PASS" if not blockers else "FAIL",
            "blocking_reasons": blockers,
        },
        "mitigation": {
            "status": mitigation_status,
            "detail": (
                "No qualified OS-level isolation or no-network control is evidenced by this audit job."
                if is_training
                else "Training mitigation does not apply to this environment."
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--audit-result", required=True, type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--audit-step-outcome", required=True)
    parser.add_argument("--validation-step-outcome", required=True)
    parser.add_argument("--installation-step-outcome", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = build_status(
        environment=args.environment,
        commit=args.commit,
        audit_result=args.audit_result,
        sbom=args.sbom,
        audit_step_outcome=args.audit_step_outcome,
        validation_step_outcome=args.validation_step_outcome,
        installation_step_outcome=args.installation_step_outcome,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_name(f"{args.output.name}.tmp")
    temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    temporary.replace(args.output)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
