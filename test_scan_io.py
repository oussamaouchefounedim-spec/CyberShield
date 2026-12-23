import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import scan_io
from scan_io import snapshot_file


class SnapshotFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "sample.bin"

    def test_hashes_in_bounded_blocks_and_spools_same_content_for_yara(self):
        content = bytes(range(251)) * 37
        self.path.write_bytes(content)
        original_blocks = scan_io._read_blocks
        block_sizes = []

        def record_blocks(stream, chunk_size):
            for block in original_blocks(stream, chunk_size):
                block_sizes.append(len(block))
                yield block

        with patch("scan_io._read_blocks", side_effect=record_blocks):
            with snapshot_file(
                self.path,
                max_bytes=len(content),
                chunk_size=257,
                sample_size=1024,
                copy_for_yara=True,
            ) as evidence:
                self.assertEqual(evidence.sha256, hashlib.sha256(content).hexdigest())
                self.assertEqual(evidence.size, len(content))
                self.assertEqual(evidence.sample, content[:1024])
                self.assertTrue(evidence.yara_path.is_file())
                self.assertEqual(evidence.yara_path.read_bytes(), content)
        self.assertGreater(len(block_sizes), 1)
        self.assertLessEqual(max(block_sizes), 257)
        self.assertFalse(evidence.yara_path.exists())

    def test_rejects_file_over_limit_before_reading(self):
        self.path.write_bytes(b"more than limit")
        with self.assertRaisesRegex(ValueError, "Taille maximale"):
            with snapshot_file(self.path, max_bytes=4):
                self.fail("oversized file was yielded")

    def test_detects_file_change_during_stream(self):
        original = b"original bytes" * 100
        self.path.write_bytes(original)
        from scan_io import _read_blocks

        def mutate_after_first_block(stream, chunk_size):
            for index, block in enumerate(_read_blocks(stream, chunk_size)):
                yield block
                if index == 0:
                    self.path.write_bytes(b"replacement bytes" * 100)

        with patch("scan_io._read_blocks", side_effect=mutate_after_first_block):
            with self.assertRaisesRegex(ValueError, "Fichier modifié"):
                with snapshot_file(self.path, max_bytes=4096, chunk_size=64):
                    self.fail("changed file was yielded")

    def test_empty_file_has_sha256_and_zero_entropy(self):
        self.path.write_bytes(b"")
        with snapshot_file(self.path, max_bytes=0) as evidence:
            self.assertEqual(evidence.sha256, hashlib.sha256(b"").hexdigest())
            self.assertEqual(evidence.size, 0)
            self.assertEqual(evidence.entropy, 0)
            self.assertEqual(evidence.sample, b"")

    def test_unavailable_yara_snapshot_keeps_hash_and_marks_partial(self):
        import engine
        from types import SimpleNamespace

        content = b"harmless snapshot fallback"
        self.path.write_bytes(content)
        pack = SimpleNamespace(
            version=3,
            rules=SimpleNamespace(match=lambda **_kwargs: self.fail("YARA must not run")),
            session=None,
        )
        telemetry = {}
        with patch(
            "scan_io.tempfile.TemporaryDirectory",
            side_effect=PermissionError("temp denied"),
        ):
            result, status = engine._inspect(self.path, {hashlib.sha256(content).hexdigest(): "synthetic signature"}, pack, telemetry)
        self.assertEqual(status, "partial")
        self.assertEqual(result[0], hashlib.sha256(content).hexdigest())
        self.assertIn("synthetic signature", result[2])
        self.assertEqual(telemetry["YARA"]["status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
