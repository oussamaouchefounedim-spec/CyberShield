import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import offline
from engine import inspect
from release_assets import ALLOWED, BRANDING, assets, verify_bundle
from stage_distribution import SOURCES


class TestEmberRelease(unittest.TestCase):
    def test_allowed_assets(self):
        names = {Path(p).name for p, _ in assets(".")}
        self.assertEqual(
            {name for name in names if name.endswith(".onnx")},
            {"language.onnx", "temporal.onnx"},
        )
        self.assertNotIn("pe_metrics.json", names)
        branded = {
            Path(path).relative_to(Path("assets/branding")).as_posix(): Path(
                destination
            ).as_posix()
            for path, destination in assets(".")
            if Path(path).is_relative_to(Path("assets/branding"))
        }
        expected_branding = {
            name: (Path("assets/branding") / Path(name).parent).as_posix()
            for name in BRANDING
        }
        self.assertEqual(branded, expected_branding)
        self.assertEqual(
            set(ALLOWED), set(json.loads(Path("models/checksums.json").read_bytes()))
        )
        for denied in ("pe.onnx", "pe_metrics.json", "../baseline/pe.onnx"):
            with self.assertRaises(ValueError):
                offline.verified(denied)

    def test_tamper(self):
        with tempfile.TemporaryDirectory() as d, patch.object(offline, "ROOT", Path(d)):
            root = Path(d)
            name = "temporal.onnx"
            (root / "checksums.json").write_text(json.dumps(ALLOWED))
            with self.assertRaises(FileNotFoundError):
                offline.verified(name)
            (root / name).write_bytes(b"damaged")
            with self.assertRaises(ValueError):
                offline.verified(name)
            (root / "checksums.json").write_text(json.dumps({name: "0" * 64}))
            with self.assertRaises(ValueError):
                offline.verified(name)

    def test_excess(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch("release_assets.assets", return_value=[]),
        ):
            root = Path(d)
            (root / "extra.onnx").write_bytes(b"not-a-model")
            with self.assertRaises(ValueError):
                verify_bundle(root)

    def test_bundle_preserves_asset_subdirectories(self):
        with tempfile.TemporaryDirectory() as d:
            bundle = Path(d) / "CyberShield"
            internal = bundle / "_internal"
            for source, destination in assets("."):
                target = internal / destination / Path(source).name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(Path(source).read_bytes())
            verify_bundle(bundle)

    def test_source_stage_includes_runtime_imports(self):
        required = {
            "about_dialog.py",
            "archive_security.py",
            "contracts.py",
            "product_metadata.py",
            "scan_io.py",
            "social_dialog.py",
            "social_links.py",
            "social_promotions.py",
        }
        self.assertTrue(required.issubset(set(SOURCES)))

    def test_only_ember_for_mz(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch("offline.temporal_alert", return_value=False) as detector,
        ):
            file = Path(d) / "sample.exe"
            file.write_bytes(b"MZ" + bytes(128))
            pack = Mock()
            pack.rules.match.return_value = []
            pack.session = True
            inspect(file, {}, pack)
            pack.predict.assert_not_called()
            detector.assert_called_once()
            pack.rules.match.assert_called_once()
            file.write_bytes(b"plain text")
            pack.predict.return_value = 0.1
            inspect(file, {}, pack)
            pack.predict.assert_called_once()
