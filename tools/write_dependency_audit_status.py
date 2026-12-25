"""Write audit, CycloneDX, policy, and mitigation outcomes for one CI job."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

SUPPORTED_SPEC_VERSIONS = {"1.4", "1.5", "1.6", "1.7"}
LIGHTGBM_CVE = "CVE-2026-92786"
REQUIRED_ISOLATION_CHECKS = {
    "non_root_user",
    "network_none",
    "read_only_rootfs",
    "capabilities_dropped",
    "no_new_privileges",
    "memory_limit",
    "cpu_limit",
    "pids_limit",
    "tmp_size_limit",
    "source_read_only",
    "inputs_read_only",
    "outputs_tmpfs",
    "no_secrets_passed",
    "docker_socket_absent",
    "worker_non_root_user",
    "worker_network_unavailable",
    "worker_project_read_only",
    "worker_input_read_only",
    "worker_home_is_temporary",
    "worker_pip_check",
    "worker_lightgbm_version",
    "worker_git_directory_absent",
    "worker_qa_directory_absent",
    "worker_output_writable",
    "output_allowlist_enforced",
}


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
        return (
            "AUDIT_ERROR",
            None,
            [],
            f"Audit result file is unreadable: {type(exc).__name__}",
        )
    if (
        not isinstance(result, dict)
        or result.get("schema_version") != 1
        or result.get("environment") != environment
        or result.get("commit") != commit
    ):
        return (
            "AUDIT_ERROR",
            None,
            [],
            "Audit result structure or provenance is invalid",
        )
    audit = result.get("audit")
    if not isinstance(audit, dict):
        return "AUDIT_ERROR", None, [], "Audit result has no audit object"
    status = audit.get("status")
    if status not in {"PASS", "VULNERABILITIES_FOUND", "AUDIT_ERROR"}:
        return "AUDIT_ERROR", None, [], "Audit result has an unknown status"
    exit_code = audit.get("exit_code")
    if exit_code is not None and (
        not isinstance(exit_code, int) or isinstance(exit_code, bool)
    ):
        return "AUDIT_ERROR", None, [], "Audit result has an invalid exit code"
    vulnerability_ids = audit.get("vulnerability_ids", [])
    if not isinstance(vulnerability_ids, list) or any(
        not isinstance(item, str) or not item for item in vulnerability_ids
    ):
        return (
            "AUDIT_ERROR",
            exit_code,
            [],
            "Audit result has invalid vulnerability identifiers",
        )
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
        return (
            "SBOM_ERROR",
            [],
            f"SBOM file is missing or invalid JSON: {type(exc).__name__}",
            None,
        )
    if not isinstance(document, dict):
        return "SBOM_ERROR", [], "SBOM root is not an object", None
    if (
        document.get("bomFormat") != "CycloneDX"
        or document.get("specVersion") not in SUPPORTED_SPEC_VERSIONS
    ):
        return (
            "SBOM_ERROR",
            [],
            "SBOM format or specification version is unsupported",
            None,
        )

    vulnerabilities = document.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        return "SBOM_ERROR", [], "SBOM vulnerabilities field is malformed", None
    if any(
        not isinstance(item, dict) or not isinstance(item.get("id"), str)
        for item in vulnerabilities
    ):
        return "SBOM_ERROR", [], "SBOM contains a malformed vulnerability entry", None
    vulnerability_ids = sorted({item["id"] for item in vulnerabilities})

    components = document.get("components")
    if not isinstance(components, list) or not components:
        return (
            "SBOM_INCOMPLETE",
            vulnerability_ids,
            "SBOM has no complete component inventory",
            None,
        )
    properties = _properties(document)
    if (
        properties.get("org.cybershield:environment") != environment
        or properties.get("org.cybershield:source-commit") != commit
    ):
        return (
            "SBOM_INCOMPLETE",
            vulnerability_ids,
            "SBOM environment or commit provenance is missing",
            None,
        )
    if properties.get("org.cybershield:inventory-mode") != "resolved-transitive":
        return (
            "SBOM_INCOMPLETE",
            vulnerability_ids,
            "SBOM does not contain a resolved transitive graph",
            None,
        )

    references: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            return (
                "SBOM_ERROR",
                vulnerability_ids,
                "SBOM contains a non-object component",
                None,
            )
        values = (
            component.get("name"),
            component.get("version"),
            component.get("bom-ref"),
        )
        if not all(isinstance(value, str) and value for value in values):
            return (
                "SBOM_ERROR",
                vulnerability_ids,
                "SBOM component is missing required fields",
                None,
            )
        if component["bom-ref"] in references:
            return (
                "SBOM_ERROR",
                vulnerability_ids,
                "SBOM has duplicate component references",
                None,
            )
        references.add(component["bom-ref"])

    dependencies = document.get("dependencies", [])
    if not isinstance(dependencies, list):
        return (
            "SBOM_ERROR",
            vulnerability_ids,
            "SBOM dependency graph is malformed",
            None,
        )
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            return (
                "SBOM_ERROR",
                vulnerability_ids,
                "SBOM has a malformed dependency entry",
                None,
            )
        reference = dependency.get("ref")
        targets = dependency.get("dependsOn", [])
        if (
            not isinstance(reference, str)
            or reference not in references
            or not isinstance(targets, list)
            or any(
                not isinstance(target, str) or target not in references
                for target in targets
            )
        ):
            return (
                "SBOM_ERROR",
                vulnerability_ids,
                "SBOM dependency graph references a missing component",
                None,
            )

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return (
        "COMPLETE",
        vulnerability_ids,
        "Resolved CycloneDX inventory and provenance verified",
        digest,
    )


def _read_isolation_result(
    path: Path | None, environment: str, commit: str
) -> tuple[str, str, str | None]:
    if path is None:
        return "NOT_RUN", "Isolation result path was not supplied", None
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "NOT_RUN", "Isolation result file is missing", None
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return "FAIL", f"Isolation result is unreadable: {type(exc).__name__}", None
    if (
        not isinstance(report, dict)
        or report.get("schema_version") != 1
        or report.get("environment") != environment
        or report.get("commit") != commit
        or report.get("operation") != "probe"
    ):
        return "FAIL", "Isolation result structure or provenance is invalid", None
    checks = report.get("checks")
    cleanup = report.get("cleanup")
    source_snapshot = report.get("source_snapshot")
    if (
        report.get("status") != "PASS"
        or not isinstance(checks, dict)
        or not REQUIRED_ISOLATION_CHECKS.issubset(checks)
        or any(value is not True for value in checks.values())
        or report.get("container_removed") is not True
        or not isinstance(cleanup, dict)
        or cleanup.get("container_removed") is not True
        or cleanup.get("source_stage_removed") is not True
        or not isinstance(source_snapshot, dict)
        or source_snapshot.get("git_directory_mounted") is not False
        or source_snapshot.get("untracked_qa_staged") is not False
    ):
        return (
            "FAIL",
            "One or more sandbox isolation checks failed or are missing",
            None,
        )
    worker = report.get("worker_probe")
    image = report.get("image")
    output = report.get("output_files")
    probe_file = (
        output.get("isolation-probe.json") if isinstance(output, dict) else None
    )
    if (
        not isinstance(worker, dict)
        or worker.get("environment") != environment
        or worker.get("status") != "PASS"
        or worker.get("lightgbm") != "4.7.0"
        or not isinstance(image, dict)
        or image.get("environment") != environment
        or not isinstance(image.get("base_image"), str)
        or not image["base_image"].startswith("python:3.12-slim-bookworm@sha256:")
        or not isinstance(probe_file, dict)
        or not isinstance(probe_file.get("sha256"), str)
        or len(probe_file["sha256"]) != 64
        or any(
            character not in "0123456789abcdef"
            for character in probe_file["sha256"].casefold()
        )
        or not isinstance(probe_file.get("size_bytes"), int)
        or probe_file["size_bytes"] <= 0
    ):
        return (
            "FAIL",
            "Isolation report lacks a valid worker, image, or output proof",
            None,
        )
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return (
        "PASS",
        "Docker configuration and in-container isolation probes verified",
        digest,
    )


def build_status(
    *,
    environment: str,
    commit: str,
    audit_result: Path,
    sbom: Path,
    audit_step_outcome: str,
    validation_step_outcome: str,
    installation_step_outcome: str,
    isolation_result: Path | None = None,
) -> dict[str, Any]:
    audit_status, exit_code, audit_vulnerability_ids, audit_detail = _read_audit_result(
        audit_result, environment, commit
    )
    sbom_status, sbom_vulnerability_ids, sbom_detail, sbom_sha256 = _read_sbom(
        sbom, environment, commit
    )
    is_training = environment.endswith("-training")
    if is_training:
        isolation_status, isolation_detail, isolation_sha256 = _read_isolation_result(
            isolation_result, environment, commit
        )
    else:
        isolation_status, isolation_detail, isolation_sha256 = (
            "NOT_APPLICABLE",
            "Training isolation does not apply to this environment.",
            None,
        )
    vulnerability_ids = sorted(
        set(audit_vulnerability_ids) | set(sbom_vulnerability_ids)
    )
    if audit_status == "AUDIT_ERROR":
        reported_audit_status = "AUDIT_ERROR"
    elif vulnerability_ids:
        reported_audit_status = "VULNERABILITIES_FOUND"
    else:
        reported_audit_status = audit_status
    if audit_step_outcome in {
        "failure",
        "cancelled",
        "timed_out",
    } and reported_audit_status in {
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

    if not is_training:
        installation_status = "NOT_APPLICABLE"
    elif installation_step_outcome == "success":
        installation_status = "PASS"
    elif installation_step_outcome == "failure":
        installation_status = "FAIL"
    else:
        installation_status = "NOT_RUN"

    has_lightgbm_cve = LIGHTGBM_CVE in vulnerability_ids
    operational_evidence_complete = (
        tool_execution_status == "COMPLETED"
        and sbom_status == "COMPLETE"
        and (not is_training or installation_status == "PASS")
        and (not is_training or isolation_status == "PASS")
    )
    if not is_training:
        mitigation_status = "NOT_APPLICABLE"
        risk_status = "NOT_APPLICABLE"
        training_execution_authorization = "NOT_APPLICABLE"
    elif has_lightgbm_cve and operational_evidence_complete:
        mitigation_status = "MITIGATED"
        risk_status = "MITIGATED"
        training_execution_authorization = (
            "ISOLATED_SANDBOX_ONLY"
            if set(vulnerability_ids) == {LIGHTGBM_CVE}
            else "BLOCKED"
        )
    elif has_lightgbm_cve:
        mitigation_status = "NOT_VERIFIED"
        risk_status = "UNMITIGATED" if isolation_status != "PASS" else "NOT_VERIFIED"
        training_execution_authorization = "BLOCKED"
    elif vulnerability_ids:
        mitigation_status = "NOT_VERIFIED"
        risk_status = "UNMITIGATED"
        training_execution_authorization = "BLOCKED"
    elif operational_evidence_complete:
        mitigation_status = "ISOLATION_VERIFIED"
        risk_status = "NO_KNOWN_TRAINING_VULNERABILITY"
        training_execution_authorization = "ISOLATED_SANDBOX_ONLY"
    else:
        mitigation_status = "NOT_VERIFIED"
        risk_status = "UNKNOWN"
        training_execution_authorization = "BLOCKED"

    if not is_training:
        mitigation_detail = "Training mitigation does not apply to this environment."
    elif has_lightgbm_cve and isolation_status == "PASS":
        mitigation_detail = "LightGBM remains vulnerable; sandbox isolation is evidenced but does not close the vulnerability or release gate."
    elif isolation_status != "PASS":
        mitigation_detail = "Training isolation proof is missing or failed."
    else:
        mitigation_detail = (
            "Isolation is evidenced; no LightGBM CVE was reported by this audit."
        )

    blockers: list[str] = []
    if reported_audit_status not in {"PASS", "VULNERABILITIES_FOUND"}:
        blockers.append(
            f"dependency audit did not complete cleanly: {reported_audit_status}"
        )
    if tool_execution_status != "COMPLETED":
        blockers.append(f"pip-audit tool execution status is {tool_execution_status}")
    if sbom_status != "COMPLETE":
        blockers.append(f"SBOM status is {sbom_status}")
    if is_training and installation_status != "PASS":
        blockers.append(f"training installation status is {installation_status}")
    if is_training and isolation_status != "PASS":
        blockers.append(f"training isolation status is {isolation_status}")
    release_gate = "FAIL" if vulnerability_ids or blockers else "PASS"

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
        "isolation": {
            "status": isolation_status,
            "path": isolation_result.name if isolation_result is not None else None,
            "sha256": isolation_sha256,
            "detail": isolation_detail,
        },
        "policy": {
            "status": "PASS" if not blockers else "FAIL",
            "blocking_reasons": blockers,
            "scope": "AUDIT_EVIDENCE_VALIDITY; RELEASE_AUTHORIZATION_IS_SEPARATE",
        },
        "vulnerability_status": "OPEN" if has_lightgbm_cve else "NOT_DETECTED",
        "risk_status": risk_status,
        "release_gate": release_gate,
        "release_authorization": "NO-GO" if release_gate == "FAIL" else "GO",
        "training_execution_authorization": training_execution_authorization,
        "mitigation": {
            "status": mitigation_status,
            "detail": mitigation_detail,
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
    parser.add_argument("--isolation-result", type=Path)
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
        isolation_result=args.isolation_result,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_name(f"{args.output.name}.tmp")
    temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    temporary.replace(args.output)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
