"""Bounded, HTTPS-only preparation tests with synthetic HTTP responses."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[2]
PREPARERS = (
    ROOT / "prepare_models.py",
    ROOT / "advanced2" / "prepare_models.py",
    ROOT / "suite3" / "suite" / "prepare_models.py",
)


def load_preparer(path: Path):
    name = (
        "_cybershield_test_prepare_"
        + hashlib.sha256(str(path).encode()).hexdigest()[:12]
    )
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Impossible de charger {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Response(io.BytesIO):
    def __init__(self, data: bytes, url: str, length: str | None = None):
        super().__init__(data)
        self._url = url
        self.headers = {} if length is None else {"Content-Length": length}

    def geturl(self):
        return self._url


class ModelDownloadSecurity(unittest.TestCase):
    def fixture(self, module, root: Path):
        payloads = {
            "language.onnx": b"pinned-language",
            "tokenizer.json": b"pinned-tokenizer",
        }
        allowed = {
            name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()
        }
        (root / "checksums.json").write_text(json.dumps(allowed))
        module.ROOT = root
        module.ALLOWED = allowed
        module.ASSET_LIMITS = {name: 64 for name in payloads}
        return payloads

    def test_downloads_are_bounded_and_hash_pinned_for_each_generation(self):
        for path in PREPARERS:
            with (
                self.subTest(generation=path.parent),
                tempfile.TemporaryDirectory() as folder,
            ):
                module = load_preparer(path)
                root = Path(folder)
                payloads = self.fixture(module, root)
                responses = []
                for data in payloads.values():
                    responses.append(Response(data, module.BASE + "fixture"))
                with patch.object(
                    module, "_safe_urlopen", side_effect=responses
                ) as open_url:
                    module.prepare()
                self.assertEqual(open_url.call_count, 2)
                for name, data in payloads.items():
                    self.assertEqual((root / name).read_bytes(), data)

    def test_rejects_redirect_outside_trusted_https_hosts(self):
        for path in PREPARERS:
            with (
                self.subTest(generation=path.parent),
                tempfile.TemporaryDirectory() as folder,
            ):
                module = load_preparer(path)
                root = Path(folder)
                self.fixture(module, root)
                response = Response(b"pinned-language", "https://outside.invalid/model")
                with (
                    patch.object(module, "_safe_urlopen", return_value=response),
                    self.assertRaises(ValueError),
                ):
                    module.prepare()
                self.assertFalse((root / "language.onnx").exists())

    def test_redirect_is_rejected_before_requesting_untrusted_destination(self):
        for path in PREPARERS:
            with self.subTest(generation=path.parent):
                module = load_preparer(path)
                handler = module._TrustedRedirectHandler()
                with self.assertRaises(ValueError):
                    handler.redirect_request(
                        Request(module.BASE + "fixture"),
                        None,
                        302,
                        "Found",
                        {},
                        "http://127.0.0.1/latest/meta-data/",
                    )

    def test_rejects_oversize_response_even_without_content_length(self):
        for path in PREPARERS:
            with (
                self.subTest(generation=path.parent),
                tempfile.TemporaryDirectory() as folder,
            ):
                module = load_preparer(path)
                root = Path(folder)
                self.fixture(module, root)
                module.ASSET_LIMITS["language.onnx"] = 8
                response = Response(b"012345678", module.BASE + "fixture")
                with (
                    patch.object(module, "_safe_urlopen", return_value=response),
                    self.assertRaises(ValueError),
                ):
                    module.prepare()
                self.assertFalse((root / "language.onnx").exists())

    def test_rejects_incomplete_response_without_publishing(self):
        for path in PREPARERS:
            with (
                self.subTest(generation=path.parent),
                tempfile.TemporaryDirectory() as folder,
            ):
                module = load_preparer(path)
                root = Path(folder)
                self.fixture(module, root)
                response = Response(b"short", module.BASE + "fixture", length="20")
                with (
                    patch.object(module, "_safe_urlopen", return_value=response),
                    self.assertRaises(ValueError),
                ):
                    module.prepare()
                self.assertFalse((root / "language.onnx").exists())


if __name__ == "__main__":
    unittest.main()
