"""Validate dependency and isolation artifacts, then report risk separately."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from tools.validate_dependency_audit_evidence import evidence_failure_reason

ENVIRONMENTS = (
    "root-runtime-ubuntu",
    "root-runtime-windows",
    "root-development-windows",
    "root-training",
    "advanced2-runtime",
    "advanced2-training",
    "phase25-runtime",
    "windows-packaging-lock",
)
TRAINING_ENVIRONMENTS = ("root-training", "advanced2-training")
LIGHTGBM_CVE = "CVE-2026-92786"


def _find_unique(root: Path, name: str) -> Path | None:
    matches = [path for path in root.rglob(name) if path.is_file()]
    return matches[0] if len(matches) == 1 else None


def _verify_artifact_manifest(root: Path, environment: str) -> str | None:
    manifest_path = _find_unique(root, f"{environment}-evidence.sha256")
    if manifest_path is None:
        return "dependency evidence manifest is missing or ambiguous"
    try:
        lines = manifest_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        return f"dependency evidence manifest is unreadable: {type(exc).__name__}"
    if not lines:
        return "dependency evidence manifest is empty"
    seen: set[str] = set()
    for line in lines:
        parts = line.split("  ", 1)
        if len(parts) != 2 or len(parts[0]) != 64 or parts[1] in seen:
            return "dependency evidence manifest entry is malformed"
        digest, filename = parts
        if any(character not in "0123456789abcdef" for character in digest):
            return "dependency evidence manifest digest is malformed"
        artifact = _find_unique(root, filename)
        if (
            artifact is None
            or hashlib.sha256(artifact.read_bytes()).hexdigest() != digest
        ):
            return f"dependency evidence digest does not match {filename}"
        seen.add(filename)
    required = {
        f"{environment}.cdx.json",
        f"{environment}-audit-result.json",
        f"{environment}-pip-audit.log",
        f"{environment}-status.json",
    }
    if environment in TRAINING_ENVIRONMENTS:
        required.update(
            {f"{environment}-isolation-report.json", "isolation-probe.json"}
        )
    if not required.issubset(seen):
        return "dependency evidence manifest omits one or more required artifacts"
    return None


def _status_record(
    root: Path, environment: str, commit: str
) -> tuple[dict[str, Any] | None, str | None]:
    status_path = _find_unique(root, f"{environment}-status.json")
    if status_path is None:
        return None, "dependency status file is missing or ambiguous"
    try:
        status = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return None, f"dependency status is unreadable: {type(exc).__name__}"
    if not isinstance(status, dict) or status.get("schema_version") != 1:
        return None, "dependency status has an unknown schema"
    if status.get("environment") != environment or status.get("commit") != commit:
        return None, "dependency status environment or commit provenance does not match"
    try:
        relative_status_path = status_path.relative_to(root)
    except ValueError:
        return status, "dependency status is outside the downloaded artifact directory"
    artifact_root = (
        root / relative_status_path.parts[0]
        if len(relative_status_path.parts) > 1
        else root
    )
    evidence_error = evidence_failure_reason(status_path)
    if evidence_error:
        return status, evidence_error
    manifest_error = _verify_artifact_manifest(artifact_root, environment)
    if manifest_error:
        return status, manifest_error

    sbom_record = status.get("sbom")
    if not isinstance(sbom_record, dict):
        return status, "SBOM status record is malformed"
    sbom_path = _find_unique(artifact_root, str(sbom_record.get("path", "")))
    if sbom_path is None or hashlib.sha256(
        sbom_path.read_bytes()
    ).hexdigest() != sbom_record.get("sha256"):
        return status, "SBOM file is missing or its recorded digest does not match"

    audit_result_path = _find_unique(artifact_root, f"{environment}-audit-result.json")
    if audit_result_path is None:
        return status, "raw pip-audit result is missing"
    try:
        audit_result = json.loads(audit_result_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return status, f"raw pip-audit result is unreadable: {type(exc).__name__}"
    raw_audit = audit_result.get("audit") if isinstance(audit_result, dict) else None
    if (
        not isinstance(audit_result, dict)
        or audit_result.get("environment") != environment
        or audit_result.get("commit") != commit
        or not isinstance(raw_audit, dict)
        or raw_audit.get("status") != status["audit"].get("status")
    ):
        return status, "raw pip-audit result does not match the validated status"

    if environment in TRAINING_ENVIRONMENTS:
        isolation_record = status.get("isolation")
        if not isinstance(isolation_record, dict):
            return status, "training isolation status is malformed"
        isolation_path = _find_unique(
            artifact_root, str(isolation_record.get("path", ""))
        )
        if isolation_path is None or hashlib.sha256(
            isolation_path.read_bytes()
        ).hexdigest() != isolation_record.get("sha256"):
            return (
                status,
                "training isolation report is missing or its digest does not match",
            )
        try:
            isolation = json.loads(isolation_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            return (
                status,
                f"training isolation report is unreadable: {type(exc).__name__}",
            )
        if (
            not isinstance(isolation, dict)
            or isolation.get("environment") != environment
            or isolation.get("commit") != commit
            or isolation.get("status") != "PASS"
        ):
            return (
                status,
                "training isolation report does not prove PASS for this commit",
            )
        try:
            sbom_document = json.loads(sbom_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            return status, f"training SBOM is unreadable: {type(exc).__name__}"
        components = (
            sbom_document.get("components") if isinstance(sbom_document, dict) else None
        )
        if not isinstance(components, list):
            return status, "training SBOM has no component inventory"
        component_names = {
            str(component.get("name", "")).casefold(): str(component.get("version", ""))
            for component in components
            if isinstance(component, dict)
        }
        if component_names.get("lightgbm") != "4.7.0":
            return status, "training SBOM does not retain LightGBM 4.7.0"
        audit_ids = set(raw_audit.get("vulnerability_ids", []))
        sbom_vulnerabilities = sbom_document.get("vulnerabilities")
        sbom_ids = (
            {
                item.get("id")
                for item in sbom_vulnerabilities
                if isinstance(item, dict) and isinstance(item.get("id"), str)
            }
            if isinstance(sbom_vulnerabilities, list)
            else set()
        )
        if LIGHTGBM_CVE not in audit_ids:
            return status, "training audit does not expose the known LightGBM CVE"
        if LIGHTGBM_CVE not in sbom_ids:
            return (
                status,
                "training CycloneDX SBOM does not expose the known LightGBM CVE",
            )
        if (
            status.get("risk_status") != "MITIGATED"
            or status.get("vulnerability_status") != "OPEN"
        ):
            return status, "training risk or vulnerability status is inconsistent"
    return status, None


def build_risk_report(
    *,
    artifact_root: Path,
    commit: str,
    isolation_job_result: str,
    dependency_audit_job_result: str,
) -> dict[str, Any]:
    environments: dict[str, Any] = {}
    failures: list[str] = []
    for environment in ENVIRONMENTS:
        status, error = _status_record(artifact_root, environment, commit)
        if status is None or error:
            failures.append(f"{environment}: {error or 'status missing'}")
            environments[environment] = {
                "evidence_validation": "FAIL",
                "detail": error or "status missing",
            }
            continue
        audit = status["audit"]
        environments[environment] = {
            "evidence_validation": "PASS",
            "audit_status": audit["status"],
            "audit_exit_code": audit["exit_code"],
            "vulnerability_ids": audit["vulnerability_ids"],
            "sbom_status": status["sbom"]["status"],
            "installation_status": status["installation"]["status"],
            "isolation_status": status["isolation"]["status"],
            "risk_status": status["risk_status"],
            "vulnerability_status": status["vulnerability_status"],
            "training_execution_authorization": status[
                "training_execution_authorization"
            ],
            "release_gate": status["release_gate"],
        }

    if isolation_job_result != "success":
        failures.append(
            f"training-isolation-validation job result is {isolation_job_result}"
        )
    if dependency_audit_job_result != "success":
        failures.append(
            f"dependency-vulnerability-audit job result is {dependency_audit_job_result}"
        )
    for environment in TRAINING_ENVIRONMENTS:
        record = environments.get(environment, {})
        if record.get("evidence_validation") != "PASS":
            continue
        ids = record.get("vulnerability_ids", [])
        if LIGHTGBM_CVE not in ids or record.get("isolation_status") != "PASS":
            failures.append(
                f"{environment}: LightGBM finding or isolation proof is missing"
            )
        if record.get("training_execution_authorization") != "ISOLATED_SANDBOX_ONLY":
            failures.append(
                f"{environment}: isolated-only training authorization is missing"
            )

    validated = not failures
    training_isolation_valid = isolation_job_result == "success" and all(
        environments.get(environment, {}).get("evidence_validation") == "PASS"
        and environments.get(environment, {}).get("isolation_status") == "PASS"
        and environments.get(environment, {}).get("vulnerability_status") == "OPEN"
        and LIGHTGBM_CVE
        in environments.get(environment, {}).get("vulnerability_ids", [])
        for environment in TRAINING_ENVIRONMENTS
    )
    training_mitigated = training_isolation_valid and all(
        environments.get(environment, {}).get("risk_status") == "MITIGATED"
        and environments.get(environment, {}).get("training_execution_authorization")
        == "ISOLATED_SANDBOX_ONLY"
        for environment in TRAINING_ENVIRONMENTS
    )
    any_findings = any(
        record.get("audit_status") == "VULNERABILITIES_FOUND"
        for record in environments.values()
        if record.get("evidence_validation") == "PASS"
    )
    report = {
        "schema_version": 1,
        "commit": commit,
        "upstream_job_results": {
            "training_isolation_validation": isolation_job_result,
            "dependency_vulnerability_audit": dependency_audit_job_result,
        },
        "report_validation": {
            "status": "PASS" if validated else "FAIL",
            "failures": failures,
        },
        "environments": environments,
        "dependency_audit": "VULNERABILITIES_FOUND" if any_findings else "PASS",
        "isolation_validation": "PASS" if training_isolation_valid else "NOT_VERIFIED",
        "risk_status": "MITIGATED" if training_mitigated else "NOT_VERIFIED",
        "vulnerability_status": "OPEN"
        if any(
            LIGHTGBM_CVE in record.get("vulnerability_ids", [])
            for record in environments.values()
        )
        else "NOT_DETECTED",
        "training_execution_authorization": "ISOLATED_SANDBOX_ONLY"
        if training_mitigated
        else "BLOCKED",
        "release_gate": "FAIL" if any_findings or not validated else "PASS",
        "release_authorization": "NO-GO" if any_findings or not validated else "GO",
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--isolation-job-result", required=True)
    parser.add_argument("--dependency-audit-job-result", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = build_risk_report(
        artifact_root=args.artifact_root,
        commit=args.commit,
        isolation_job_result=args.isolation_job_result,
        dependency_audit_job_result=args.dependency_audit_job_result,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_name(f"{args.output.name}.tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    temporary.replace(args.output)
    print(json.dumps(report, indent=2))
    return 0 if report["report_validation"]["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
