import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import install_models
from training_provenance import (
    TRAINING,
    check_experiment,
    check_promotion,
    inspect_sources,
)


def sources():
    entries = (
        {
            "file": "build/headers.csv",
            "source": "synthetic regression fixture",
            "license": "NOASSERTION",
            "label": "harmless synthetic data",
            "version": "fixture-1",
            "acquired_local": "test only",
            "models": ["models/pe.onnx"],
            "sha256": "0" * 64,
            "status": "historical-only",
        },
        {
            "file": "build/large.csv.gz",
            "source": "synthetic regression fixture",
            "license": "NOASSERTION",
            "label": "harmless synthetic data",
            "version": "fixture-1",
            "acquired_local": "test only",
            "models": ["models/pe.onnx"],
            "sha256": "1" * 64,
            "status": "historical-only",
        },
        {
            "file": "build/temporal.json",
            "source": "synthetic regression fixture",
            "license": "CC0-1.0",
            "label": "harmless synthetic data",
            "version": "fixture-1",
            "acquired_local": "test only",
            "models": ["models/temporal.onnx"],
            "sha256": "2" * 64,
            "status": "documented",
        },
    )
    return {entry["file"]: dict(entry) for entry in entries}


class TestProvenance(unittest.TestCase):
    def test_partial_permission(self):
        records = sources()
        records["build/headers.csv"].update(status="documented", license="example-only")
        with self.assertRaises(PermissionError):
            check_promotion(records, "models/pe.onnx")
        with self.assertRaises(PermissionError):
            check_promotion(records, "unknown")
        records.pop("build/large.csv.gz")
        with self.assertRaises(PermissionError):
            check_promotion(records, "models/pe.onnx")
        self.assertEqual(
            check_promotion(records, "models/temporal.onnx"), "review-only"
        )

    def test_no_copy(self):
        with (
            patch.object(install_models, "inspect_sources", return_value=sources()),
            patch("install_models.shutil.copyfile") as copy,
            self.assertRaises(PermissionError),
        ):
            install_models.install()
        copy.assert_not_called()

    def test_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            d = root / "training"
            d.mkdir(parents=True)
            (d / "inventory.json").write_text("{}")
            (d / "sources.json").write_text("[]")
            with self.assertRaises(ValueError):
                inspect_sources(root)

    def test_changed_candidate(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "candidate.onnx").write_bytes(b"invalid")
            (folder / "report.json").write_text(json.dumps({"onnx": "0" * 64}))
            with self.assertRaisesRegex(ValueError, "onnx"):
                check_experiment(folder)

    def test_repeated_specialist(self):
        try:
            reports = json.loads((TRAINING / "pe32.json").read_bytes())
        except FileNotFoundError:
            self.skipTest("Private pe32.json excluded from redistribution")
        self.assertEqual(len(reports), 2)
        a, b = reports
        for key in ("test", "manifest", "threshold", "onnx", "checkpoint", "decision"):
            self.assertEqual(a[key], b[key])
        self.assertEqual(a["decision"], "rejected")
        self.assertLess(a["test"]["recall"], a["deployed"]["metrics"]["recall"])
