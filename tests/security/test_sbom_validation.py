"""CycloneDX structure and provenance annotation tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
