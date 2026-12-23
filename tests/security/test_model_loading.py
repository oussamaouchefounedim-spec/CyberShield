"""Synthetic integrity tests for every shipped offline inference generation."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
OFFLINE_PATHS = (
    ROOT / "offline.py",
    ROOT / "advanced2" / "offline.py",
    ROOT / "suite3" / "suite" / "offline.py",
    ROOT / "CYBERSHIELD_4_PHASE25" / "app" / "legacy" / "offline.py",
)


def load_offline(path: Path):
    name = (
        "_cybershield_test_offline_"
        + hashlib.sha256(str(path).encode()).hexdigest()[:12]
    )
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Impossible de charger {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VerifiedModelLoading(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.name = "fixture.bin"
        self.data = b"trusted"
        self.allowed = {self.name: hashlib.sha256(self.data).hexdigest()}
        (self.root / "checksums.json").write_text(json.dumps(self.allowed))
        (self.root / self.name).write_bytes(self.data)

    def isolated(self, module):
        stack = ExitStack()
        stack.enter_context(patch.object(module, "ROOT", self.root))
        stack.enter_context(patch.object(module, "ALLOWED", self.allowed))
        stack.enter_context(patch.object(module, "ASSET_LIMITS", {self.name: 16}))
        self.addCleanup(stack.close)

    def test_hash_and_replacement_checks_cover_all_generations(self):
        for path in OFFLINE_PATHS:
            with self.subTest(generation=path.parent):
                module = load_offline(path)
                self.isolated(module)
                self.assertEqual(module.verified(self.name), self.data)
                (self.root / self.name).write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    module.verified(self.name)
                (self.root / self.name).write_bytes(self.data)

    def test_open_race_is_rejected_in_all_generations(self):
        for path in OFFLINE_PATHS:
            with self.subTest(generation=path.parent):
                module = load_offline(path)
                self.isolated(module)
                asset = self.root / self.name
                original_open = Path.open
                swapped = False

                def replace_before_open(
                    candidate,
                    *args,
                    _asset=asset,
                    _original_open=original_open,
                    **kwargs,
                ):
                    nonlocal swapped
                    if candidate == _asset and not swapped:
                        swapped = True
                        candidate.unlink()
                        candidate.write_bytes(b"tampered")
                    return _original_open(candidate, *args, **kwargs)

                with (
                    patch.object(Path, "open", replace_before_open),
                    self.assertRaises(ValueError),
                ):
                    module.verified(self.name)
                self.assertTrue(swapped)
                asset.write_bytes(self.data)

    def test_asset_size_limit_is_enforced(self):
        for path in OFFLINE_PATHS:
            with self.subTest(generation=path.parent):
                module = load_offline(path)
                self.isolated(module)
                with (
                    patch.object(module, "ASSET_LIMITS", {self.name: 4}),
                    self.assertRaises(ValueError),
                ):
                    module.verified(self.name)

    def test_onnx_runtime_receives_verified_bytes_not_a_path(self):
        for path in OFFLINE_PATHS:
            with self.subTest(generation=path.parent):
                module = load_offline(path)
                module.session.cache_clear()
                expected = b"verified-onnx-model"
                created = Mock()
                with (
                    patch.object(module, "verified", return_value=expected),
                    patch(
                        "onnxruntime.InferenceSession", return_value=created
                    ) as factory,
                ):
                    self.assertIs(module.session("temporal.onnx"), created)
                self.assertEqual(factory.call_args.args[0], expected)
                self.assertIsInstance(factory.call_args.args[0], bytes)
                module.session.cache_clear()

    def test_tokenizer_receives_verified_json_not_a_path(self):
        from tokenizers import Tokenizer

        for path in OFFLINE_PATHS:
            with self.subTest(generation=path.parent):
                module = load_offline(path)
                module.tokenizer.cache_clear()
                tokenizer = Mock()
                expected = b'{"model":"verified"}'
                with (
                    patch.object(module, "verified", return_value=expected),
                    patch.object(
                        Tokenizer, "from_str", return_value=tokenizer
                    ) as from_str,
                    patch.object(Tokenizer, "from_file") as from_file,
                ):
                    self.assertIs(module.tokenizer(), tokenizer)
                from_str.assert_called_once_with(expected.decode("utf8"))
                from_file.assert_not_called()
                tokenizer.enable_truncation.assert_called_once_with(max_length=128)
                module.tokenizer.cache_clear()


if __name__ == "__main__":
    unittest.main()
