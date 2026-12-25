"""Validate audit evidence without deciding whether a release is authorized."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def evidence_failure_reason(path: Path) -> str | None:
    try:
        report: Any = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "dependency audit evidence report is missing"
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return f"dependency audit evidence report is unreadable: {type(exc).__name__}"

    if not isinstance(report, dict) or report.get("schema_version") != 1:
        return "dependency audit evidence report has an unknown schema"
    audit = report.get("audit")
    sbom = report.get("sbom")
    policy = report.get("policy")
    if not isinstance(audit, dict) or audit.get("tool_execution_status") != "COMPLETED":
        return "pip-audit did not complete successfully"
    audit_status = audit.get("status")
    vulnerability_ids = audit.get("vulnerability_ids")
    exit_code = audit.get("exit_code")
    if not isinstance(vulnerability_ids, list) or any(
        not isinstance(item, str) or not item for item in vulnerability_ids
    ):
        return "dependency audit vulnerability identifiers are malformed"
    if audit_status == "PASS":
        if exit_code != 0 or vulnerability_ids:
            return "clean audit status conflicts with its exit code or findings"
    elif audit_status == "VULNERABILITIES_FOUND":
        if exit_code in (None, 0) or not vulnerability_ids:
            return (
                "vulnerable audit status is missing its original exit code or findings"
            )
    else:
        return f"dependency audit result is {audit_status or 'unknown'}"

    if not isinstance(sbom, dict) or sbom.get("status") != "COMPLETE":
        return "CycloneDX inventory is not complete and validated"
    if not isinstance(sbom.get("sha256"), str) or len(sbom["sha256"]) != 64:
        return "CycloneDX inventory digest is missing or malformed"
    if not isinstance(policy, dict) or policy.get("status") != "PASS":
        return "audit evidence validity policy did not pass"

    expected_release_gate = "FAIL" if vulnerability_ids else "PASS"
    if report.get("release_gate") != expected_release_gate:
        return "release gate does not match the recorded audit findings"
    expected_authorization = "NO-GO" if vulnerability_ids else "GO"
    if report.get("release_authorization") != expected_authorization:
        return "release authorization does not match the recorded audit findings"

    environment = report.get("environment")
    if isinstance(environment, str) and environment.endswith("-training"):
        installation = report.get("installation")
        isolation = report.get("isolation")
        if not isinstance(installation, dict) or installation.get("status") != "PASS":
            return "training dependency installation is not validated"
        if not isinstance(isolation, dict) or isolation.get("status") != "PASS":
            return "training isolation validation is not PASS"
        expected_training_authorization = (
            "ISOLATED_SANDBOX_ONLY"
            if not vulnerability_ids or set(vulnerability_ids) == {"CVE-2026-92786"}
            else "BLOCKED"
        )
        if (
            report.get("training_execution_authorization")
            != expected_training_authorization
        ):
            return "training authorization does not match the detected dependency risks"
        if "CVE-2026-92786" in vulnerability_ids:
            if report.get("vulnerability_status") != "OPEN":
                return "LightGBM vulnerability is not explicitly OPEN"
            if report.get("risk_status") != "MITIGATED":
                return "validated LightGBM isolation is not classified as MITIGATED"
            mitigation = report.get("mitigation")
            if (
                not isinstance(mitigation, dict)
                or mitigation.get("status") != "MITIGATED"
            ):
                return "validated LightGBM mitigation is not recorded"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", required=True, type=Path)
    args = parser.parse_args()
    reason = evidence_failure_reason(args.status)
    if reason:
        print(f"Dependency audit evidence: FAIL ({reason})")
        return 1
    report = json.loads(args.status.read_text(encoding="utf-8"))
    audit = report["audit"]
    print(
        "Dependency audit evidence: PASS "
        f"(audit={audit['status']}; "
        f"release_gate={report['release_gate']}; "
        "release authorization is evaluated separately)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
