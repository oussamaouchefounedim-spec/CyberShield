"""Regression tests for audit evidence, risk reporting, and release decisions."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.enforce_release_authorization import release_failure_reason
from tools.validate_dependency_audit_evidence import evidence_failure_reason
from tools.write_dependency_risk_report import build_risk_report

COMMIT = "e" * 40
CVE = "CVE-2026-92786"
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
TRAINING = {"root-training", "advanced2-training"}


def write_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


class DependencyAuditEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-audit-evidence-")
        self.root = Path(self.temp.name)
        self.status_path = self.root / "status.json"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def report(self, *, status: str = "VULNERABILITIES_FOUND") -> dict[str, Any]:
        vulnerable = status == "VULNERABILITIES_FOUND"
        ids = [CVE] if vulnerable else []
        return {
            "schema_version": 1,
            "environment": "root-training",
            "commit": COMMIT,
            "audit": {
                "status": status,
                "tool_execution_status": "COMPLETED",
                "exit_code": 1 if vulnerable else 0,
                "vulnerability_ids": ids,
            },
            "sbom": {"status": "COMPLETE", "sha256": "a" * 64},
            "policy": {"status": "PASS", "blocking_reasons": []},
            "installation": {"status": "PASS"},
            "isolation": {"status": "PASS"},
            "risk_status": "MITIGATED" if vulnerable else "NO_KNOWN_TRAINING_VULNERABILITY",
            "mitigation": {"status": "MITIGATED" if vulnerable else "ISOLATION_VERIFIED"},
            "vulnerability_status": "OPEN" if vulnerable else "NOT_DETECTED",
            "release_gate": "FAIL" if vulnerable else "PASS",
            "release_authorization": "NO-GO" if vulnerable else "GO",
            "training_execution_authorization": "ISOLATED_SANDBOX_ONLY",
        }

    def test_vulnerable_audit_is_valid_evidence_and_preserves_no_go(self) -> None:
        write_json(self.status_path, self.report())
        self.assertIsNone(evidence_failure_reason(self.status_path))

    def test_findings_with_zero_exit_code_are_rejected(self) -> None:
        report = self.report()
        report["audit"]["exit_code"] = 0
        write_json(self.status_path, report)
        self.assertIn("original exit code", evidence_failure_reason(self.status_path) or "")

    def test_missing_isolation_blocks_evidence_validation(self) -> None:
        report = self.report()
        report["isolation"]["status"] = "NOT_RUN"
        write_json(self.status_path, report)
        self.assertIn("isolation", evidence_failure_reason(self.status_path) or "")

    def test_release_authorization_rejects_valid_mitigation_no_go(self) -> None:
        write_json(
            self.status_path,
            {
                "schema_version": 1,
                "report_validation": {"status": "PASS", "failures": []},
                "vulnerability_status": "OPEN",
                "release_gate": "FAIL",
                "release_authorization": "NO-GO",
            },
        )
        self.assertIn("NO-GO", release_failure_reason(self.status_path) or "")

    def test_clean_report_can_be_authorized(self) -> None:
        write_json(self.status_path, self.report(status="PASS"))
        self.assertIsNone(evidence_failure_reason(self.status_path))
        write_json(
            self.status_path,
            {
                "schema_version": 1,
                "report_validation": {"status": "PASS", "failures": []},
                "vulnerability_status": "NOT_DETECTED",
                "release_gate": "PASS",
                "release_authorization": "GO",
            },
        )
        self.assertIsNone(release_failure_reason(self.status_path))


class DependencyRiskReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-risk-report-")
        self.root = Path(self.temp.name)
        self.write_artifacts()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_artifacts(self) -> None:
        for environment in ENVIRONMENTS:
            folder = self.root / environment
            sbom_folder = folder / "cybershield-sbom"
            isolation_folder = folder / "cybershield-training-isolation"
            sbom_folder.mkdir(parents=True, exist_ok=True)
            training = environment in TRAINING
            ids = [CVE] if training else []
            audit_status = "VULNERABILITIES_FOUND" if training else "PASS"
            audit_exit = 1 if training else 0
            sbom_name = f"{environment}.cdx.json"
            sbom_path = sbom_folder / sbom_name
            sbom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.4",
                "components": [
                    {
                        "name": "lightgbm" if training else "example",
                        "version": "4.7.0" if training else "1.0",
                        "bom-ref": "pkg:pypi/example@1.0",
                    }
                ],
                "vulnerabilities": [{"id": CVE}] if training else [],
            }
            write_json(sbom_path, sbom)
            sbom_sha = hashlib.sha256(sbom_path.read_bytes()).hexdigest()

            audit_name = f"{environment}-audit-result.json"
            write_json(
                sbom_folder / audit_name,
                {
                    "schema_version": 1,
                    "environment": environment,
                    "commit": COMMIT,
                    "audit": {
                        "status": audit_status,
                        "exit_code": audit_exit,
                        "vulnerability_ids": ids,
                    },
                },
            )
            (sbom_folder / f"{environment}-pip-audit.log").write_text(
                "synthetic audit log\n", encoding="utf-8"
            )

            isolation_name = None
            isolation_sha = None
            if training:
                isolation_name = f"{environment}-isolation-report.json"
                isolation_folder.mkdir(parents=True, exist_ok=True)
                isolation_path = isolation_folder / isolation_name
                write_json(
                    isolation_path,
                    {
                        "schema_version": 1,
                        "environment": environment,
                        "commit": COMMIT,
                        "status": "PASS",
                    },
                )
                isolation_sha = hashlib.sha256(isolation_path.read_bytes()).hexdigest()
                (isolation_folder / "isolation-probe.json").write_text("{}\n", encoding="utf-8")

            status_name = f"{environment}-status.json"
            write_json(
                sbom_folder / status_name,
                {
                    "schema_version": 1,
                    "environment": environment,
                    "commit": COMMIT,
                    "audit": {
                        "status": audit_status,
                        "tool_execution_status": "COMPLETED",
                        "exit_code": audit_exit,
                        "vulnerability_ids": ids,
                    },
                    "sbom": {
                        "status": "COMPLETE",
                        "path": sbom_name,
                        "sha256": sbom_sha,
                    },
                    "policy": {"status": "PASS", "blocking_reasons": []},
                    "installation": {"status": "PASS" if training else "NOT_APPLICABLE"},
                    "isolation": {
                        "status": "PASS" if training else "NOT_APPLICABLE",
                        "path": isolation_name,
                        "sha256": isolation_sha,
                    },
                    "risk_status": "MITIGATED" if training else "NOT_APPLICABLE",
                    "mitigation": {"status": "MITIGATED" if training else "NOT_APPLICABLE"},
                    "vulnerability_status": "OPEN" if training else "NOT_DETECTED",
                    "release_gate": "FAIL" if training else "PASS",
                    "release_authorization": "NO-GO" if training else "GO",
                    "training_execution_authorization": (
                        "ISOLATED_SANDBOX_ONLY" if training else "NOT_APPLICABLE"
                    ),
                },
            )
            evidence_files = [
                sbom_path,
                sbom_folder / audit_name,
                sbom_folder / f"{environment}-pip-audit.log",
                sbom_folder / status_name,
            ]
            if training and isolation_name:
                evidence_files.append(isolation_folder / isolation_name)
                evidence_files.append(isolation_folder / "isolation-probe.json")
            manifest = sbom_folder / f"{environment}-evidence.sha256"
            manifest.write_text(
                "".join(
                    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                    for path in sorted(evidence_files, key=lambda item: item.name.casefold())
                ),
                encoding="utf-8",
            )

    def test_complete_evidence_produces_mitigated_risk_and_no_go(self) -> None:
        report = build_risk_report(
            artifact_root=self.root,
            commit=COMMIT,
            isolation_job_result="success",
            dependency_audit_job_result="success",
        )
        self.assertEqual(report["report_validation"]["status"], "PASS")
        self.assertEqual(report["dependency_audit"], "VULNERABILITIES_FOUND")
        self.assertEqual(report["isolation_validation"], "PASS")
        self.assertEqual(report["risk_status"], "MITIGATED")
        self.assertEqual(report["vulnerability_status"], "OPEN")
        self.assertEqual(report["release_gate"], "FAIL")
        self.assertEqual(report["release_authorization"], "NO-GO")

    def test_cancelled_isolation_job_is_not_mitigated(self) -> None:
        report = build_risk_report(
            artifact_root=self.root,
            commit=COMMIT,
            isolation_job_result="cancelled",
            dependency_audit_job_result="success",
        )
        self.assertEqual(report["report_validation"]["status"], "FAIL")
        self.assertEqual(report["isolation_validation"], "NOT_VERIFIED")
        self.assertEqual(report["risk_status"], "NOT_VERIFIED")
        self.assertEqual(report["release_authorization"], "NO-GO")

    def test_failed_audit_matrix_is_not_reported_as_valid_risk_evidence(self) -> None:
        report = build_risk_report(
            artifact_root=self.root,
            commit=COMMIT,
            isolation_job_result="success",
            dependency_audit_job_result="failure",
        )
        self.assertEqual(report["report_validation"]["status"], "FAIL")
        self.assertEqual(report["release_gate"], "FAIL")
        self.assertEqual(report["release_authorization"], "NO-GO")

    def test_changed_artifact_is_rejected_by_manifest(self) -> None:
        path = (
            self.root
            / "root-training"
            / "cybershield-sbom"
            / "root-training-pip-audit.log"
        )
        path.write_text("tampered\n", encoding="utf-8")
        report = build_risk_report(
            artifact_root=self.root,
            commit=COMMIT,
            isolation_job_result="success",
            dependency_audit_job_result="success",
        )
        self.assertEqual(report["report_validation"]["status"], "FAIL")
        self.assertEqual(report["release_gate"], "FAIL")


if __name__ == "__main__":
    unittest.main()
