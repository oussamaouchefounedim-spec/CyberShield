"""CycloneDX structure and provenance annotation tests."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tools.run_dependency_audit import main as run_audit
from tools.run_dependency_audit import write_manifest_only_sbom
from tools.validate_cyclonedx import validate_and_annotate


class CycloneDXValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-sbom-test-")
        self.path = Path(self.temp.name) / "sbom.json"

    def tearDown(self):
        self.temp.cleanup()

    def test_components_and_transitive_graph_get_environment_provenance(self):
        self.path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.4",
                    "metadata": {},
                    "components": [
                        {"bom-ref": "pkg-a", "name": "Package_A", "version": "1.2"},
                        {"bom-ref": "pkg-b", "name": "package-b", "version": "2.0"},
                    ],
                    "dependencies": [
                        {"ref": "pkg-a", "dependsOn": ["pkg-b"]},
                        {"ref": "pkg-b", "dependsOn": []},
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            validate_and_annotate(
                self.path,
                environment="synthetic-test",
                commit="a" * 40,
            ),
            2,
        )
        result = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(result["components"][0]["purl"], "pkg:pypi/package-a@1.2")
        self.assertEqual(
            {item["name"]: item["value"] for item in result["metadata"]["properties"]}
            ["org.cybershield:environment"],
            "synthetic-test",
        )

    def test_invalid_dependency_graph_is_rejected(self):
        self.path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.4",
                    "components": [{"bom-ref": "pkg-a", "name": "package-a", "version": "1"}],
                    "dependencies": [{"ref": "pkg-a", "dependsOn": ["missing"]}],
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "composant absent"):
            validate_and_annotate(self.path, environment="synthetic", commit="b" * 40)

    def test_hash_lock_fallback_is_explicitly_incomplete(self):
        lock = Path(self.temp.name) / "windows.lock"
        lock.write_text(
            "first_package==1.2.3 --hash=sha256:" + "a" * 64 + "\n"
            "second-package==4.5.6 --hash=sha256:" + "b" * 64 + "\n",
            encoding="utf-8",
        )
        self.assertEqual(write_manifest_only_sbom([lock], self.path), 2)
        validate_and_annotate(
            self.path,
            environment="synthetic-lock",
            commit="c" * 40,
            audit_status="RESOLUTION_FAILED",
            inventory_mode="manifest-only-no-graph",
        )
        result = json.loads(self.path.read_text(encoding="utf-8"))
        properties = {item["name"]: item["value"] for item in result["metadata"]["properties"]}
        self.assertEqual(properties["org.cybershield:audit-status"], "RESOLUTION_FAILED")
        self.assertEqual(
            properties["org.cybershield:inventory-mode"], "manifest-only-no-graph"
        )
        self.assertNotIn("dependencies", result)
        self.assertNotIn("vulnerabilities", result)

    def test_hash_lock_resolution_failure_preserves_exit_for_final_gate(self):
        lock = Path(self.temp.name) / "windows.lock"
        lock.write_text("first_package==1.2.3 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8")
        output_dir = Path(self.temp.name) / "out"
        args = [
            "run_dependency_audit",
            "--environment",
            "synthetic-lock",
            "--output-dir",
            str(output_dir),
            "--result-output",
            str(output_dir / "synthetic-lock-audit-result.json"),
            "--commit",
            "d" * 40,
            "--requirements",
            str(lock),
            "--require-hashes",
        ]
        with (
            patch("tools.run_dependency_audit.subprocess.run", return_value=subprocess.CompletedProcess([], 3)),
            patch.object(sys, "argv", args),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(run_audit(), 0)
        document = json.loads(
            (output_dir / "synthetic-lock.cdx.json").read_text(encoding="utf-8")
        )
        properties = {
            item["name"]: item["value"] for item in document["metadata"]["properties"]
        }
        self.assertEqual(properties["org.cybershield:audit-status"], "RESOLUTION_FAILED")
        self.assertNotIn("dependencies", document)
        audit_result = json.loads(
            (output_dir / "synthetic-lock-audit-result.json").read_text(encoding="utf-8")
        )
        self.assertEqual(audit_result["audit"]["status"], "AUDIT_ERROR")
        self.assertEqual(audit_result["audit"]["exit_code"], 3)
        self.assertEqual(audit_result["sbom"]["status"], "MANIFEST_ONLY")


if __name__ == "__main__":
    unittest.main()
