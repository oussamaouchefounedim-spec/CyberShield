"""Write explicit dependency-audit, SBOM, policy, and mitigation outcomes."""

from __future__ import annotations

import argparse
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


def _read_sbom(path: Path, environment: str, commit: str) -> tuple[bool, list[str], str]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False, [], "SBOM file is missing or invalid JSON"
    if not isinstance(document, dict):
        return False, [], "SBOM root is not an object"
    properties = _properties(document)
    components = document.get("components")
    vulnerabilities = document.get("vulnerabilities", [])
    if (
        document.get("bomFormat") != "CycloneDX"
        or document.get("specVersion") not in SUPPORTED_SPEC_VERSIONS
        or not isinstance(components, list)
        or not components
        or not isinstance(vulnerabilities, list)
        or properties.get("org.cybershield:environment") != environment
        or properties.get("org.cybershield:source-commit") != commit
    ):
        return False, [], "SBOM structure or provenance metadata is incomplete"
    if properties.get("org.cybershield:inventory-mode") != "resolved-transitive":
        return False, [], "SBOM does not contain a resolved transitive dependency graph"
    references: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            return False, [], "SBOM contains a non-object component"
        values = (component.get("name"), component.get("version"), component.get("bom-ref"))
        if not all(isinstance(value, str) and value for value in values):
            return False, [], "SBOM component is missing its name, version, or bom-ref"
        if component["bom-ref"] in references:
            return False, [], "SBOM contains duplicate component bom-ref values"
        references.add(component["bom-ref"])
    dependencies = document.get("dependencies", [])
    if not isinstance(dependencies, list):
        return False, [], "SBOM dependency graph is malformed"
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            return False, [], "SBOM contains a malformed dependency entry"
        reference = dependency.get("ref")
        targets = dependency.get("dependsOn", [])
        if (
            not isinstance(reference, str)
            or reference not in references
            or not isinstance(targets, list)
            or any(not isinstance(target, str) or target not in references for target in targets)
        ):
            return False, [], "SBOM dependency graph references a missing component"
    if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in vulnerabilities):
        return False, [], "SBOM vulnerability entry is malformed"
    vulnerability_ids = sorted(
        {item["id"] for item in vulnerabilities}
    )
    return True, vulnerability_ids, "Resolved CycloneDX inventory and provenance verified"


def build_status(
    *,
    environment: str,
    commit: str,
    sbom: Path,
    audit_step_outcome: str,
    installation_step_outcome: str,
) -> dict[str, Any]:
    sbom_complete, vulnerability_ids, sbom_detail = _read_sbom(sbom, environment, commit)
    is_training = environment.endswith("-training")
    if vulnerability_ids:
        audit_status = "DEPENDENCY_AUDIT_FAIL"
    elif sbom_complete and audit_step_outcome == "success":
        audit_status = "DEPENDENCY_AUDIT_PASS"
    else:
        audit_status = "DEPENDENCY_AUDIT_ERROR"

    if not is_training:
        install_status = "INSTALLATION_NOT_ASSESSED_BY_AUDIT_JOB"
        mitigation_status = "MITIGATION_NOT_APPLICABLE"
    elif installation_step_outcome == "success":
        install_status = "INSTALLATION_PASS"
        mitigation_status = "MITIGATION_NOT_VERIFIED"
    elif installation_step_outcome == "failure":
        install_status = "INSTALLATION_FAIL"
        mitigation_status = "MITIGATION_NOT_VERIFIED"
    else:
        install_status = "INSTALLATION_NOT_ASSESSED"
        mitigation_status = "MITIGATION_NOT_VERIFIED"

    sbom_status = "SBOM_COMPLETE" if sbom_complete else "SBOM_INCOMPLETE"
    policy_pass = (
        audit_status == "DEPENDENCY_AUDIT_PASS"
        and sbom_complete
        and (not is_training or install_status == "INSTALLATION_PASS")
    )
    return {
        "environment": environment,
        "source_commit": commit,
        "dependency_audit": {
            "status": audit_status,
            "workflow_step_outcome": audit_step_outcome,
            "vulnerability_ids": vulnerability_ids,
        },
        "installation": {
            "status": install_status,
            "workflow_step_outcome": installation_step_outcome,
        },
        "sbom": {"status": sbom_status, "path": sbom.name, "detail": sbom_detail},
        "security_policy": "SECURITY_POLICY_PASS" if policy_pass else "SECURITY_POLICY_FAIL",
        "mitigation": {
            "status": mitigation_status,
            "detail": (
                "No qualified OS-level isolation or no-network control is evidenced by this audit job."
                if is_training
                else "No training mitigation applies to this environment."
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--audit-step-outcome", required=True)
    parser.add_argument("--installation-step-outcome", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = build_status(
        environment=args.environment,
        commit=args.commit,
        sbom=args.sbom,
        audit_step_outcome=args.audit_step_outcome,
        installation_step_outcome=args.installation_step_outcome,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["security_policy"] == "SECURITY_POLICY_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
