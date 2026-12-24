"""Synthetic regression tests for the dependency-audit evidence pipeline."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.enforce_dependency_audit_policy import policy_failure_reason
from tools.run_dependency_audit import run_dependency_audit
from tools.write_dependency_audit_status import build_status
from tools.write_dependency_audit_status import main as write_status_main

COMMIT = "a" * 40


def write_sbom(
    path: Path,
    *,
    environment: str = "root-training",
    commit: str = COMMIT,
    vulnerabilities: list[dict[str, str]] | None = None,
    inventory_mode: str = "resolved-transitive",
) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "components": [
            {"name": "example", "version": "1.0", "bom-ref": "pkg:pypi/example@1.0"}
        ],
        "dependencies": [{"ref": "pkg:pypi/example@1.0", "dependsOn": []}],
        "vulnerabilities": vulnerabilities or [],
        "metadata": {
            "properties": [
                {"name": "org.cybershield:environment", "value": environment},
                {"name": "org.cybershield:source-commit", "value": commit},
                {"name": "org.cybershield:inventory-mode", "value": inventory_mode},
            ]
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")


class DependencyAuditStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-audit-status-")
        self.root = Path(self.temp.name)
        self.sbom = self.root / "root-training.cdx.json"
        self.audit_result = self.root / "root-training-audit-result.json"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_audit_result(
        self,
        *,
        environment: str = "root-training",
        status: str = "PASS",
        exit_code: int | None = 0,
        vulnerability_ids: list[str] | None = None,
        commit: str = COMMIT,
    ) -> None:
        result = {
            "schema_version": 1,
            "environment": environment,
            "commit": commit,
            "audit": {
                "tool": "pip-audit",
                "status": status,
                "exit_code": exit_code,
                "vulnerability_ids": vulnerability_ids or [],
                "detail": "synthetic regression fixture",
            },
            "sbom": {
                "path": self.sbom.name,
                "generated": self.sbom.is_file(),
                "status": "UNVALIDATED" if self.sbom.is_file() else "MISSING",
            },
        }
        self.audit_result.write_text(json.dumps(result), encoding="utf-8")

    def status(
        self,
        *,
        environment: str = "root-training",
        audit_step: str = "success",
        validation_step: str = "success",
        installation: str = "success",
    ) -> dict[str, object]:
        return build_status(
            environment=environment,
            commit=COMMIT,
            audit_result=self.audit_result,
            sbom=self.sbom,
            audit_step_outcome=audit_step,
            validation_step_outcome=validation_step,
            installation_step_outcome=installation,
        )

    def test_ci_001_clean_audit_generates_report_and_passes_policy(self) -> None:
        write_sbom(self.sbom)
        self.write_audit_result()
        report = self.status()
        self.assertEqual(report["audit"]["status"], "PASS")
        self.assertEqual(report["sbom"]["status"], "COMPLETE")
        self.assertEqual(report["policy"]["status"], "PASS")

    def test_ci_002_vulnerability_is_reported_and_policy_fails(self) -> None:
        write_sbom(self.sbom, vulnerabilities=[{"id": "CVE-2026-92786"}])
        self.write_audit_result(
            status="VULNERABILITIES_FOUND",
            exit_code=1,
            vulnerability_ids=["CVE-2026-92786"],
        )
        report = self.status()
        self.assertEqual(report["audit"]["status"], "VULNERABILITIES_FOUND")
        self.assertEqual(report["audit"]["exit_code"], 1)
        self.assertEqual(report["sbom"]["status"], "COMPLETE")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_ci_003_resolution_error_is_not_a_pass(self) -> None:
        self.write_audit_result(status="AUDIT_ERROR", exit_code=2)
        report = self.status()
        self.assertEqual(report["audit"]["status"], "AUDIT_ERROR")
        self.assertEqual(report["sbom"]["status"], "SBOM_ERROR")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_ci_004_missing_sbom_is_reported(self) -> None:
        self.write_audit_result()
        report = self.status()
        self.assertEqual(report["audit"]["status"], "PASS")
        self.assertEqual(report["sbom"]["status"], "SBOM_ERROR")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_ci_005_invalid_audit_json_does_not_crash(self) -> None:
        write_sbom(self.sbom)
        self.audit_result.write_text("{invalid json", encoding="utf-8")
        report = self.status()
        self.assertEqual(report["audit"]["status"], "AUDIT_ERROR")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_invalid_sbom_json_is_reported_without_crashing(self) -> None:
        self.sbom.write_text("{invalid json", encoding="utf-8")
        self.write_audit_result()
        report = self.status()
        self.assertEqual(report["sbom"]["status"], "SBOM_ERROR")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_ci_006_nonzero_pip_audit_code_is_preserved(self) -> None:
        write_sbom(self.sbom, vulnerabilities=[{"id": "CVE-2026-92786"}])
        self.write_audit_result(
            status="VULNERABILITIES_FOUND",
            exit_code=1,
            vulnerability_ids=["CVE-2026-92786"],
        )
        report = self.status()
        self.assertEqual(report["audit"]["exit_code"], 1)
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_ci_007_missing_inputs_produce_unknown_or_error_states(self) -> None:
        report = self.status(audit_step="skipped", validation_step="skipped", installation="skipped")
        self.assertEqual(report["audit"]["status"], "NOT_RUN")
        self.assertEqual(report["sbom"]["status"], "SBOM_ERROR")
        self.assertEqual(report["installation"]["status"], "NOT_RUN")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_ci_008_complete_sbom_survives_audit_error(self) -> None:
        write_sbom(self.sbom)
        self.write_audit_result(status="AUDIT_ERROR", exit_code=2)
        report = self.status()
        self.assertEqual(report["audit"]["status"], "AUDIT_ERROR")
        self.assertEqual(report["sbom"]["status"], "COMPLETE")
        self.assertTrue(report["sbom"]["sha256"])
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_audit_error_and_vulnerability_findings_are_both_preserved(self) -> None:
        write_sbom(self.sbom, vulnerabilities=[{"id": "CVE-2026-92786"}])
        self.write_audit_result(
            status="AUDIT_ERROR",
            exit_code=1,
            vulnerability_ids=["CVE-2026-92786"],
        )
        report = self.status()
        self.assertEqual(report["audit"]["status"], "AUDIT_ERROR")
        self.assertEqual(report["audit"]["vulnerability_ids"], ["CVE-2026-92786"])
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_ci_009_root_training_is_assessed(self) -> None:
        write_sbom(self.sbom)
        self.write_audit_result()
        report = self.status(environment="root-training")
        self.assertEqual(report["installation"]["status"], "PASS")
        self.assertEqual(report["mitigation"]["status"], "NOT_VERIFIED")
        self.assertEqual(report["policy"]["status"], "PASS")

    def test_ci_010_advanced2_training_is_assessed_independently(self) -> None:
        write_sbom(self.sbom, environment="advanced2-training")
        self.write_audit_result(environment="advanced2-training")
        report = self.status(environment="advanced2-training")
        self.assertEqual(report["environment"], "advanced2-training")
        self.assertEqual(report["installation"]["status"], "PASS")
        self.assertEqual(report["policy"]["status"], "PASS")

    def test_manifest_only_sbom_is_incomplete(self) -> None:
        write_sbom(self.sbom, inventory_mode="manifest-only-no-graph")
        self.write_audit_result()
        report = self.status()
        self.assertEqual(report["sbom"]["status"], "SBOM_INCOMPLETE")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_validation_failure_blocks_policy_even_with_valid_json(self) -> None:
        write_sbom(self.sbom)
        self.write_audit_result()
        report = self.status(validation_step="failure")
        self.assertEqual(report["sbom"]["status"], "SBOM_ERROR")
        self.assertEqual(report["policy"]["status"], "FAIL")

    def test_writer_succeeds_after_writing_a_failed_policy_report(self) -> None:
        write_sbom(self.sbom, vulnerabilities=[{"id": "CVE-2026-92786"}])
        self.write_audit_result(
            status="VULNERABILITIES_FOUND",
            exit_code=1,
            vulnerability_ids=["CVE-2026-92786"],
        )
        output = self.root / "status.json"
        argv = [
            "write_dependency_audit_status.py",
            "--environment",
            "root-training",
            "--commit",
            COMMIT,
            "--audit-result",
            str(self.audit_result),
            "--sbom",
            str(self.sbom),
            "--audit-step-outcome",
            "success",
            "--validation-step-outcome",
            "success",
            "--installation-step-outcome",
            "success",
            "--output",
            str(output),
        ]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(write_status_main(), 0)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["policy"]["status"], "FAIL")

    def test_final_policy_gate_rejects_the_written_vulnerability_report(self) -> None:
        write_sbom(self.sbom, vulnerabilities=[{"id": "CVE-2026-92786"}])
        self.write_audit_result(
            status="VULNERABILITIES_FOUND",
            exit_code=1,
            vulnerability_ids=["CVE-2026-92786"],
        )
        report = self.status()
        status_path = self.root / "status.json"
        status_path.write_text(json.dumps(report), encoding="utf-8")
        self.assertIn("VULNERABILITIES_FOUND", policy_failure_reason(status_path) or "")

    @patch("tools.run_dependency_audit.subprocess.run")
    def test_audit_collector_preserves_exit_code_one_and_continues(self, run_mock) -> None:
        def write_vulnerable_sbom(command, **_kwargs):
            output = Path(command[-1])
            write_sbom(
                output,
                vulnerabilities=[{"id": "CVE-2026-92786"}],
                environment="root-training",
            )
            return SimpleNamespace(returncode=1, stdout="", stderr="")

        run_mock.side_effect = write_vulnerable_sbom
        result_path = self.root / "collector-result.json"
        result = run_dependency_audit(
            environment="root-training",
            requirements=[],
            output_dir=self.root / "out",
            result_path=result_path,
            commit=COMMIT,
        )
        self.assertEqual(result["audit"]["status"], "VULNERABILITIES_FOUND")
        self.assertEqual(result["audit"]["exit_code"], 1)
        self.assertTrue(result_path.is_file())
        self.assertTrue(result["audit"]["log_sha256"])

    @patch("tools.run_dependency_audit.subprocess.run")
    def test_collection_error_does_not_hide_vulnerability_ids(self, run_mock) -> None:
        def write_vulnerable_sbom(command, **_kwargs):
            write_sbom(Path(command[-1]), vulnerabilities=[{"id": "CVE-2026-92786"}])
            return SimpleNamespace(
                returncode=1,
                stdout="Found 1 known vulnerability in 1 package\n",
                stderr="ERROR: dependency collection failed for one requirement\n",
            )

        run_mock.side_effect = write_vulnerable_sbom
        result = run_dependency_audit(
            environment="root-training",
            requirements=[],
            output_dir=self.root / "out",
            result_path=self.root / "collector-result.json",
            commit=COMMIT,
        )
        self.assertEqual(result["audit"]["status"], "AUDIT_ERROR")
        self.assertEqual(result["audit"]["vulnerability_ids"], ["CVE-2026-92786"])

    @patch("tools.run_dependency_audit.subprocess.run")
    def test_audit_collector_captures_tool_error_without_sbom(self, run_mock) -> None:
        run_mock.return_value = SimpleNamespace(returncode=2, stdout="", stderr="")
        result = run_dependency_audit(
            environment="root-training",
            requirements=[],
            output_dir=self.root / "out",
            result_path=self.root / "collector-result.json",
            commit=COMMIT,
        )
        self.assertEqual(result["audit"]["status"], "AUDIT_ERROR")
        self.assertEqual(result["audit"]["exit_code"], 2)
        self.assertEqual(result["sbom"]["status"], "MISSING")

    @patch("tools.run_dependency_audit.subprocess.run")
    def test_audit_timeout_is_written_as_error(self, run_mock) -> None:
        run_mock.side_effect = __import__("subprocess").TimeoutExpired("pip-audit", 1200)
        result = run_dependency_audit(
            environment="root-training",
            requirements=[],
            output_dir=self.root / "out",
            result_path=self.root / "collector-result.json",
            commit=COMMIT,
        )
        self.assertEqual(result["audit"]["status"], "AUDIT_ERROR")
        self.assertIsNone(result["audit"]["exit_code"])


if __name__ == "__main__":
    unittest.main()
