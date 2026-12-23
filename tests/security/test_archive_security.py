"""Harmless synthetic archive tests for bounded in-process inspection."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import stat
import tarfile
import tempfile
import time
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

import archive_security


def inspector(path: Path):
    payload = path.read_bytes()
    score = 95 if payload == b"synthetic-security-marker" else 0
    reason = "Synthetic archive marker" if score else "Aucun indicateur"
    return (hashlib.sha256(payload).hexdigest(), score, reason, 0.0), "complete"


def make_zip(path: Path, members: list[tuple[str, bytes]], *, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression=compression) as archive:
        for name, payload in members:
            archive.writestr(name, payload)


def make_tar(path: Path, members: list[tuple[str, bytes]]):
    with tarfile.open(path, "w") as archive:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


class ArchiveSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-archive-test-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def scan(self, path: Path, **limits):
        return archive_security.scan_archive(
            path,
            inspector,
            limits=archive_security.ArchiveLimits(**limits),
        )

    def test_valid_and_empty_zip(self):
        valid = self.root / "valid.zip"
        make_zip(valid, [("one.txt", b"hello"), ("dir/two.txt", b"world")])
        result = self.scan(valid)
        self.assertTrue(result.complete, result.reasons)
        self.assertEqual(result.format, "zip")
        self.assertEqual(result.entries, 2)
        self.assertEqual(result.decompressed_bytes, 10)

        empty = self.root / "empty.zip"
        make_zip(empty, [])
        empty_result = self.scan(empty)
        self.assertTrue(empty_result.complete, empty_result.reasons)
        self.assertEqual(empty_result.entries, 0)

    def test_detects_synthetic_member_without_using_member_name_as_path(self):
        path = self.root / "marker.zip"
        make_zip(
            path,
            [
                ("../../outside.txt", b"ignored path traversal"),
                ("marker.txt", b"synthetic-security-marker"),
            ],
        )
        result = self.scan(path)
        self.assertEqual(result.score, 95)
        self.assertFalse(result.complete)
        self.assertFalse((self.root.parent / "outside.txt").exists())

    def test_traversal_absolute_names_and_case_collisions_are_partial(self):
        path = self.root / "paths.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            make_zip(path, [("../escape", b"x"), ("C:/Windows/file", b"y"), ("A.txt", b"1"), ("a.TXT", b"2")])
        result = self.scan(path)
        self.assertFalse(result.complete)
        self.assertTrue(any("Chemin" in reason or "Traversée" in reason for reason in result.reasons))
        self.assertIn("Collision de noms dans l'archive", result.reasons)
        self.assertFalse((self.root.parent / "escape").exists())

    def test_control_and_bidirectional_format_names_are_partial(self):
        path = self.root / "control-names.zip"
        make_zip(path, [("delete\x7f.txt", b"x"), ("name\u202eexe.txt", b"y")])
        result = self.scan(path)
        self.assertFalse(result.complete)
        self.assertTrue(any("Caractère de contrôle" in reason for reason in result.reasons))

    def test_truncated_and_corrupt_archives_are_partial(self):
        path = self.root / "valid.zip"
        make_zip(path, [("a", b"content")])
        truncated = self.root / "truncated.zip"
        truncated.write_bytes(path.read_bytes()[:-12])
        corrupt = self.root / "corrupt.zip"
        corrupt.write_bytes(b"not a zip")
        self.assertFalse(self.scan(truncated).complete)
        self.assertFalse(self.scan(corrupt).complete)

    def test_symlink_member_is_never_followed(self):
        path = self.root / "link.zip"
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(info, "../../target")
        result = self.scan(path)
        self.assertFalse(result.complete)
        self.assertIn("Lien ou type spécial dans l'archive ignoré", result.reasons)

    def test_nested_zip_shares_depth_and_byte_quotas(self):
        nested_bytes = io.BytesIO()
        with zipfile.ZipFile(nested_bytes, "w") as archive:
            archive.writestr("inner.txt", b"inner")
        path = self.root / "nested.zip"
        make_zip(path, [("nested.zip", nested_bytes.getvalue())])
        result = self.scan(path, max_depth=0)
        self.assertFalse(result.complete)
        self.assertTrue(any("profondeur" in reason for reason in result.reasons))

        nested = self.scan(path)
        self.assertTrue(nested.complete, nested.reasons)
        self.assertEqual(nested.entries, 2)

    def test_entry_member_and_total_quotas_are_enforced(self):
        path = self.root / "many.zip"
        make_zip(path, [("a", b"12345"), ("b", b"67890")], compression=zipfile.ZIP_STORED)
        entry_limited = self.scan(path, max_entries=1)
        self.assertFalse(entry_limited.complete)
        self.assertIn("Limite globale de 1 entrées atteinte", entry_limited.reasons)

        member_limited = self.scan(path, max_member_bytes=4)
        self.assertFalse(member_limited.complete)
        self.assertTrue(any("taille" in reason.casefold() for reason in member_limited.reasons))

        total_limited = self.scan(path, max_total_bytes=6)
        self.assertFalse(total_limited.complete)
        self.assertIn("Limite totale de décompression atteinte", total_limited.reasons)

        metadata_limited = self.scan(path, max_central_directory_bytes=8)
        self.assertFalse(metadata_limited.complete)
        self.assertTrue(any("répertoire central" in reason.casefold() for reason in metadata_limited.reasons))

    def test_encrypted_zip_member_is_partial(self):
        path = self.root / "encrypted.zip"
        make_zip(path, [("secret.txt", b"not encrypted fixture")])
        data = bytearray(path.read_bytes())
        local = data.find(b"PK\x03\x04")
        central = data.find(b"PK\x01\x02")
        self.assertGreaterEqual(local, 0)
        self.assertGreaterEqual(central, 0)
        local_flags = int.from_bytes(data[local + 6 : local + 8], "little") | 1
        central_flags = int.from_bytes(data[central + 8 : central + 10], "little") | 1
        data[local + 6 : local + 8] = local_flags.to_bytes(2, "little")
        data[central + 8 : central + 10] = central_flags.to_bytes(2, "little")
        path.write_bytes(data)
        result = self.scan(path)
        self.assertFalse(result.complete)
        self.assertIn("Membre ZIP chiffré non analysé", result.reasons)

    def test_tar_links_and_duplicates_are_partial(self):
        path = self.root / "links.tar"
        with tarfile.open(path, "w") as archive:
            regular = tarfile.TarInfo("same.txt")
            regular.size = 1
            archive.addfile(regular, io.BytesIO(b"a"))
            duplicate = tarfile.TarInfo("SAME.TXT")
            duplicate.size = 1
            archive.addfile(duplicate, io.BytesIO(b"b"))
            link = tarfile.TarInfo("shortcut")
            link.type = tarfile.SYMTYPE
            link.linkname = "../../target"
            archive.addfile(link)
        result = self.scan(path)
        self.assertFalse(result.complete)
        self.assertIn("Collision de noms dans l'archive TAR", result.reasons)
        self.assertIn("Lien ou type spécial TAR ignoré", result.reasons)

    def test_gzip_bzip2_xz_and_tar_are_supported(self):
        payload = b"plain compressed test data"
        cases = (
            ("payload.gz", gzip.compress(payload), "gzip"),
            ("payload.bz2", bz2.compress(payload), "bzip2"),
            ("payload.xz", lzma.compress(payload), "xz"),
        )
        for name, compressed, expected in cases:
            path = self.root / name
            path.write_bytes(compressed)
            result = self.scan(path)
            self.assertTrue(result.complete, (name, result.reasons))
            self.assertEqual(result.format, expected)
            self.assertEqual(result.decompressed_bytes, len(payload))

        tar_path = self.root / "payload.tar"
        make_tar(tar_path, [("file.txt", payload)])
        tar_result = self.scan(tar_path)
        self.assertTrue(tar_result.complete, tar_result.reasons)
        self.assertEqual(tar_result.format, "tar")

    def test_unsupported_format_and_inaccessible_archive_are_explicit(self):
        unsupported = self.root / "payload.7z"
        unsupported.write_bytes(b"synthetic unsupported format")
        unsupported_result = self.scan(unsupported)
        self.assertFalse(unsupported_result.complete)
        self.assertEqual(unsupported_result.format, "unsupported")
        missing = self.scan(self.root / "missing.zip")
        self.assertFalse(missing.complete)
        self.assertTrue(missing.reasons)

    def test_timeout_is_partial(self):
        path = self.root / "slow.zip"
        make_zip(path, [("file.txt", b"content")])
        expired = time.monotonic() + 1.0
        with patch("archive_security.time.monotonic", return_value=expired):
            result = self.scan(path, max_seconds=1e-12)
        self.assertFalse(result.complete)
        self.assertTrue(any("Temps maximal" in reason for reason in result.reasons))

    def test_input_changes_after_snapshot_do_not_change_scanned_bytes(self):
        path = self.root / "snapshot.zip"
        make_zip(path, [("marker", b"synthetic-security-marker")])
        original_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        observations = []

        def mutate_after_snapshot(member_path):
            observations.append(member_path.read_bytes())
            path.write_bytes(b"changed after private archive snapshot")
            return inspector(member_path)

        result = archive_security.scan_archive(path, mutate_after_snapshot)
        self.assertEqual(result.source_sha256, original_hash)
        self.assertEqual(observations, [b"synthetic-security-marker"])
        self.assertEqual(result.score, 95)


if __name__ == "__main__":
    unittest.main()
