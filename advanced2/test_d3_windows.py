"""Windows crash probes on harmless notes only."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import TEST, Store

DATA = b"CyberShield harmless test"


def interrupt(root, stage):
    store = Store(root / "db")
    uid = next(store.vault_rows())[0]
    sync = os.fsync
    count = 0

    def stop(fd):
        nonlocal count
        sync(fd)
        count += 1
        if stage == str(count):
            os._exit(81)

    with (
        patch("engine.os.fsync", stop),
        patch.object(store, "_finish_release", lambda *_: os._exit(83)),
    ):
        store.release(uid, True)


@unittest.skipUnless(os.name == "nt", "Win32")
class WindowsRestore(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.p = self.root / "note"
        self.p.write_bytes(DATA)
        self.open_store()
        self.s.isolate(self.p, TEST, "probe")
        self.uid, self.blob = self.s.db.execute(
            "SELECT id,payload FROM vault"
        ).fetchone()

    def open_store(self):
        self.s = Store(self.root / "db")
        self.addCleanup(self.s.db.close)

    def crash(self, stage):
        self.s.db.close()
        result = subprocess.run(
            [sys.executable, "-B", __file__, str(self.root), stage],
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 83 if stage == "published" else 81)
        self.open_store()

    def retry(self):
        self.s.db.close()
        self.open_store()
        self.assertEqual(self.s.recover_restores(), 0)
        self.assertFalse(list(self.root.glob(".cs-*.tmp")))
        self.s.release(self.uid, True)
        self.assertEqual(self.p.read_bytes(), DATA)
        self.assertFalse(list(self.s.vault_rows()))
        self.assertEqual(
            self.s.db.execute(
                "SELECT count(*) FROM audit WHERE action='Restauration'"
            ).fetchone(),
            (1,),
        )

    def test_locked_stage(self):
        import ctypes
        from ctypes import wintypes as wt

        self.crash("1")
        self.assertFalse(self.p.exists())
        (tmp,) = self.root.glob(".cs-*.tmp")
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            wt.LPVOID,
            wt.DWORD,
            wt.DWORD,
            wt.HANDLE,
        ]
        k.CreateFileW.restype = wt.HANDLE
        h = k.CreateFileW(str(tmp), 0x80000000, 1, None, 3, 128, None)
        self.assertNotEqual(h, wt.HANDLE(-1).value)
        try:
            self.assertEqual(self.s.recover_restores(), 1)
            self.assertEqual(tmp.read_bytes(), self.blob)
            self.assertNotIn(DATA, tmp.read_bytes())
        finally:
            self.assertTrue(k.CloseHandle(wt.HANDLE(h)))
        self.retry()

    def test_crash_after_cleartext_flush(self):
        self.crash("2")
        self.assertFalse(os.path.lexists(self.p))
        (tmp,) = self.root.glob(".cs-*.tmp")
        self.assertEqual(tmp.read_bytes(), self.blob)
        self.retry()

    def test_crash_after_publication(self):
        self.crash("published")
        before = self.p.stat()
        self.retry()
        self.assertTrue(os.path.samestat(before, self.p.stat()))

    def test_exclusive_and_failure(self):
        sync = os.fsync

        def fail(fd):
            sync(fd)
            if os.fstat(fd).st_size == len(DATA):
                with self.assertRaises(PermissionError):
                    self.p.read_bytes()
                raise OSError("forced failure")

        with (
            patch("engine.os.fsync", fail),
            self.assertRaisesRegex(OSError, "forced failure"),
        ):
            self.s.release(self.uid, True)
        self.assertFalse(os.path.lexists(self.p))
        self.retry()

    def test_late_destination(self):
        publish = self.s._publish_windows

        def late(*args):
            self.p.write_bytes(b"other")
            return publish(*args)

        with (
            patch.object(self.s, "_publish_windows", late),
            self.assertRaises(FileExistsError),
        ):
            self.s.release(self.uid, True)
        self.assertEqual(self.p.read_bytes(), b"other")
        self.assertEqual(next(self.s.vault_rows())[0], self.uid)


if __name__ == "__main__":
    interrupt(Path(sys.argv[1]), sys.argv[2])
