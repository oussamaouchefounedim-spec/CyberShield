"""Central pipeline archive verdict aggregation tests."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import archive_security
import engine


class ArchivePipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-archive-pipeline-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def write_zip(path, members):
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, payload in members:
                archive.writestr(name, payload)

    def test_detected_member_is_kept_in_outer_scan_telemetry(self):
        payload = b"synthetic harmless detected member"
        path = self.root / "nested.zip"
        self.write_zip(path, [("member.txt", payload)])
        telemetry = {}
        result, status = engine._inspect(
            path,
            {hashlib.sha256(payload).hexdigest(): "Synthetic rule match"},
            None,
            telemetry,
        )
        self.assertEqual(status, "complete")
        self.assertEqual(result[1], 100)
        self.assertIn("Synthetic rule match", result[2])
        self.assertEqual(telemetry["Archives"]["status"], "EXECUTED")

    def test_partial_archive_keeps_a_detection_and_never_becomes_complete(self):
        payload = b"synthetic harmless detected member"
        path = self.root / "partial.zip"
        self.write_zip(path, [("../escape.txt", b"ignored"), ("member.txt", payload)])
        result, status = engine._inspect(
            path,
            {hashlib.sha256(payload).hexdigest(): "Synthetic rule match"},
            None,
            {},
        )
        self.assertEqual(status, "partial")
        self.assertEqual(result[1], 100)
        self.assertIn("Synthetic rule match", result[2])
        self.assertIn("Traversée", result[2])

    def test_unsupported_archive_is_partial(self):
        path = self.root / "unknown.7z"
        path.write_bytes(b"not a supported archive")
        telemetry = {}
        _, status = engine._inspect(path, {}, None, telemetry)
        self.assertEqual(status, "partial")
        self.assertEqual(telemetry["Archives"]["status"], "NOT_AVAILABLE")

    def test_change_between_file_evidence_and_archive_snapshot_is_partial(self):
        path = self.root / "snapshot.zip"
        self.write_zip(path, [("member.txt", b"first version")])
        replacement = self.root / "replacement.zip"
        self.write_zip(replacement, [("member.txt", b"second version")])
        original_scan = archive_security.scan_archive

        def mutate_then_scan(source, inspector, *, limits=archive_security.DEFAULT_LIMITS):
            Path(source).write_bytes(replacement.read_bytes())
            return original_scan(source, inspector, limits=limits)

        telemetry = {}
        with patch("engine.archive_security.scan_archive", side_effect=mutate_then_scan):
            result, status = engine._inspect(path, {}, None, telemetry)
        self.assertEqual(status, "partial")
        self.assertIn("Archive modifiée entre les snapshots", result[2])
        self.assertEqual(telemetry["Archives"]["status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
