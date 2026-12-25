"""Enforce the independently recorded publication release decision."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def release_failure_reason(path: Path) -> str | None:
    try:
        report: Any = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "dependency risk report is missing"
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return f"dependency risk report is unreadable: {type(exc).__name__}"
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        return "dependency risk report has an unknown schema"
    validation = report.get("report_validation")
    if not isinstance(validation, dict) or validation.get("status") != "PASS":
        return "risk evidence is incomplete or inconsistent"
    if (
        report.get("release_gate") != "PASS"
        or report.get("release_authorization") != "GO"
    ):
        if report.get("vulnerability_status") == "OPEN":
            return "NO-GO: LightGBM vulnerability remains OPEN; publication is blocked"
        return "NO-GO: release gate is not PASS"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--risk-report", required=True, type=Path)
    args = parser.parse_args()
    reason = release_failure_reason(args.risk_report)
    if reason:
        print(f"Release authorization: {reason}")
        return 1
    print("Release authorization: GO")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
