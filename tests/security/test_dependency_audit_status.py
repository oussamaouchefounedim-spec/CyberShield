"""Regression tests for explicit dependency audit outcome reporting."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tools.write_dependency_audit_status import build_status

COMMIT = "a" * 40


def write_sbom(path: Path, *, vulnerabilities=None, inventory_mode="resolved-transitive"):
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "components": [{"name": "example", "version": "1.0", "bom-ref": "pkg:pypi/example@1.0"}],
        "vulnerabilities": vulnerabilities or [],
        "metadata": {
            "properties": [
                {"name": "org.cybershield:environment", "value": "root-training"},
                {"name": "org.cybershield:source-commit", "value": COMMIT},
                {"name": "org.cybershield:inventory-mode", "value": inventory_mode},
            ]
        },
    }
    path.write_text(json.dumps(document), encoding="utf-8")


class DependencyAuditStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-audit-status-")
        self.sbom = Path(self.temp.name) / "root-training.cdx.json"

    def tearDown(self):
        self.temp.cleanup()

    def status(self, *, audit="success", installation="success"):
        return build_status(
            environment="root-training",
            commit=COMMIT,
            sbom=self.sbom,
            audit_step_outcome=audit,
            installation_step_outcome=installation,
        )

    def test_vulnerable_complete_sbom_keeps_audit_and_policy_failing(self):
        write_sbom(self.sbom, vulnerabilities=[{"id": "CVE-2026-92786"}])
        result = self.status(audit="failure")
        self.assertEqual(result["dependency_audit"]["status"], "DEPENDENCY_AUDIT_FAIL")
        self.assertEqual(result["sbom"]["status"], "SBOM_COMPLETE")
        self.assertEqual(result["security_policy"], "SECURITY_POLICY_FAIL")
        self.assertEqual(result["mitigation"]["status"], "MITIGATION_NOT_VERIFIED")

    def test_clean_audit_requires_complete_sbom_and_installation(self):
        write_sbom(self.sbom)
        result = self.status()
        self.assertEqual(result["dependency_audit"]["status"], "DEPENDENCY_AUDIT_PASS")
        self.assertEqual(result["sbom"]["status"], "SBOM_COMPLETE")
        self.assertEqual(result["installation"]["status"], "INSTALLATION_PASS")
        self.assertEqual(result["security_policy"], "SECURITY_POLICY_PASS")

    def test_manifest_only_inventory_is_not_reported_as_complete(self):
        write_sbom(self.sbom, inventory_mode="manifest-only-no-graph")
        result = self.status(audit="failure")
        self.assertEqual(result["dependency_audit"]["status"], "DEPENDENCY_AUDIT_ERROR")
        self.assertEqual(result["sbom"]["status"], "SBOM_INCOMPLETE")
        self.assertEqual(result["security_policy"], "SECURITY_POLICY_FAIL")

    def test_failed_training_installation_fails_policy_even_with_clean_audit(self):
        write_sbom(self.sbom)
        result = self.status(installation="failure")
        self.assertEqual(result["dependency_audit"]["status"], "DEPENDENCY_AUDIT_PASS")
        self.assertEqual(result["installation"]["status"], "INSTALLATION_FAIL")
        self.assertEqual(result["security_policy"], "SECURITY_POLICY_FAIL")


if __name__ == "__main__":
    unittest.main()
