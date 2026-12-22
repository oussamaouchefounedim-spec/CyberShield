"""Two independent SQLite connections, one harmless quarantined note."""

import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from engine import TEST, Store


class Finalization(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.base = self.root / "db"
        self.store = Store(self.base)
        self.addCleanup(self.store.db.close)
        self.p = self.root / "note.txt"
        self.data = b"CyberShield harmless test"
        self.p.write_bytes(self.data)
        self.store.isolate(self.p, TEST, "test", consent_confirmed=True)
        self.uid = next(self.store.vault_rows())[0]

    def count(self):
        return self.store.db.execute(
            "SELECT count(*) FROM audit WHERE action='Restauration' AND sha=?", (TEST,)
        ).fetchone()[0]

    def check_finished(self):
        self.assertEqual(self.p.read_bytes(), self.data)
        self.assertEqual(self.count(), 1)
        self.assertFalse(list(self.root.glob(".cs-*.tmp")))
        for table in ("vault", "restore_identity", "restore_files", "vault_ops"):
            self.assertEqual(
                self.store.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0
            )
        self.assertEqual(
            self.store.db.execute("PRAGMA integrity_check").fetchone(), ("ok",)
        )

    def test_overlap_after_publish(self):
        ready, resume = threading.Event(), threading.Event()

        def first():
            a = Store(self.base)
            finish = a._finish_release

            def pause(*args):
                ready.set()
                if not resume.wait(15):
                    raise TimeoutError
                return finish(*args)

            try:
                with patch.object(a, "_finish_release", pause):
                    a.release(self.uid, True, consent_confirmed=True)
            finally:
                a.db.close()

        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(first)
            try:
                self.assertTrue(ready.wait(10))
                before = self.p.stat()
                self.store.release(self.uid, True, consent_confirmed=True)
            finally:
                resume.set()
            with self.assertRaisesRegex(ValueError, "finalis"):
                result.result()
        self.assertTrue(os.path.samestat(before, self.p.stat()))
        self.check_finished()

    def test_concurrent_retries_after_rollback(self):
        self.store.db.execute(
            "CREATE TEMP TRIGGER fail BEFORE INSERT ON audit "
            "BEGIN SELECT RAISE(ABORT,'interruption'); END"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.release(self.uid, True, consent_confirmed=True)
        self.assertEqual(self.count(), 0)
        self.assertEqual(next(self.store.vault_rows())[0], self.uid)
        barrier = threading.Barrier(3, timeout=10)
        before = self.p.stat()

        def retry():
            a = Store(self.base)
            finish = a._finish_release

            def together(*args):
                barrier.wait()
                return finish(*args)

            try:
                with patch.object(a, "_finish_release", together):
                    a.release(self.uid, True, consent_confirmed=True)
                return "success"
            except ValueError as exc:
                self.assertIn("finalis", str(exc))
                return "conflict"
            finally:
                a.db.close()

        with ThreadPoolExecutor(3) as pool:
            jobs = [pool.submit(retry) for _ in range(3)]
            self.assertCountEqual(
                [j.result() for j in jobs], ["success", "conflict", "conflict"]
            )
        self.assertTrue(os.path.samestat(before, self.p.stat()))
        self.check_finished()

    def test_zero_deleted_no_success(self):
        self.store.db.execute(
            "CREATE TEMP TRIGGER skip BEFORE DELETE ON vault BEGIN SELECT RAISE(IGNORE); END"
        )
        with self.assertRaisesRegex(ValueError, "finalis"):
            self.store.release(self.uid, True, consent_confirmed=True)
        self.assertEqual(self.count(), 0)
        self.assertEqual(next(self.store.vault_rows())[0], self.uid)
        self.store.db.execute("DROP TRIGGER skip")
        self.store.release(self.uid, True, consent_confirmed=True)
        self.check_finished()
