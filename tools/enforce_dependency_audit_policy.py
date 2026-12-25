"""Fail a CI job unless its previously written dependency policy report passes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def policy_failure_reason(path: Path) -> str | None:
    try:
        report: Any = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "security status report is missing"
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return f"security status report is unreadable: {type(exc).__name__}"
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        return "security status report has an unknown schema"
    policy = report.get("policy")
    if not isinstance(policy, dict) or policy.get("status") != "PASS":
        reasons = policy.get("blocking_reasons") if isinstance(policy, dict) else None
        if isinstance(reasons, list) and reasons:
            return "; ".join(str(reason) for reason in reasons)
        return "security policy status is not PASS"
    audit = report.get("audit")
    sbom = report.get("sbom")
    installation = report.get("installation")
    isolation = report.get("isolation")
    if not isinstance(audit, dict) or audit.get("status") != "PASS":
        status = (
            audit.get("status", "unknown") if isinstance(audit, dict) else "missing"
        )
        return f"dependency audit status is {status}"
    if not isinstance(sbom, dict) or sbom.get("status") != "COMPLETE":
        return "CycloneDX SBOM status is not COMPLETE"
    if str(report.get("environment", "")).endswith("-training") and (
        not isinstance(installation, dict) or installation.get("status") != "PASS"
    ):
        return "training dependency installation status is not PASS"
    if str(report.get("environment", "")).endswith("-training") and (
        not isinstance(isolation, dict) or isolation.get("status") != "PASS"
    ):
        return "training isolation validation status is not PASS"
    if (
        report.get("vulnerability_status") == "OPEN"
        or report.get("release_gate") == "FAIL"
    ):
        return "a known dependency vulnerability keeps the release gate closed"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", required=True, type=Path)
    args = parser.parse_args()
    reason = policy_failure_reason(args.status)
    if reason:
        print(f"Dependency security policy: FAIL ({reason})")
        return 1
    print("Dependency security policy: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
