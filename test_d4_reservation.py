"""Only disposable notes, never the installed vault."""

import hashlib
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import TEST, Store

DATA = b"CyberShield harmless test"


def interrupt(root, stage):
    s = Store(root / "db")
    uid = next(s.vault_rows())[0]
    sync = os.fsync
    n = 0

    def flush(fd):
        nonlocal n
        sync(fd)
        n += 1
        if stage == str(n):
            os._exit(81)

    def trace(sql):
        if stage == "transaction" and sql.startswith("DELETE FROM vault_ops"):
            os._exit(82)

    s.db.set_trace_callback(trace)
    if stage == "published":
        s._finish_release = lambda *_: os._exit(83)
    with patch("engine.os.fsync", flush):
        s.release(uid, True, consent_confirmed=True)
    raise AssertionError(stage)


@unittest.skipUnless(os.name == "nt", "Windows staging")
class Reservation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.p = self.root / "note"
        self.p.write_bytes(DATA)
        self.connect()
        self.s.isolate(self.p, TEST, "D4-C1", consent_confirmed=True)
        self.uid = next(self.s.vault_rows())[0]

    def connect(self):
        self.s = Store(self.root / "db")
        self.addCleanup(self.s.db.close)

    def verify(self):
        self.assertEqual(hashlib.sha256(self.p.read_bytes()).hexdigest(), TEST)
        self.assertEqual(self.p.stat().st_nlink, 1)
        self.assertEqual([x for x in self.root.iterdir() if x.is_file()], [self.p])
        for table in ("vault", "vault_ops", "restore_files", "restore_identity"):
            self.assertEqual(
                self.s.db.execute("SELECT COUNT(*) FROM " + table).fetchone(), (0,)
            )
        self.assertEqual(
            self.s.db.execute(
                "SELECT sha FROM audit WHERE action='Restauration'"
            ).fetchall(),
            [(TEST,)],
        )
        self.assertEqual(
            self.s.db.execute("PRAGMA integrity_check").fetchall(), [("ok",)]
        )

    def restart(self, stage, code):
        self.s.db.close()
        result = subprocess.run(
            [sys.executable, "-B", __file__, str(self.root), stage],
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, code)
        self.connect()
        self.assertEqual(self.s.recover_restores(), 0)
        self.assertEqual(
            self.s.db.execute(
                "SELECT count(*) FROM audit WHERE action='Restauration'"
            ).fetchone(),
            (0,),
        )
        self.assertEqual(next(self.s.vault_rows())[0], self.uid)
        self.assertEqual(self.p.exists(), code != 81)
        before = self.p.stat() if self.p.exists() else None
        self.s.release(self.uid, True, consent_confirmed=True)
        if before:
            self.assertTrue(os.path.samestat(before, self.p.stat()))
        self.verify()

    def test_stage(self):
        self.restart("1", 81)

    def test_writing(self):
        self.restart("2", 81)

    def test_published(self):
        self.restart("published", 83)

    def test_transaction(self):
        self.restart("transaction", 82)

    def test_registration_abort(self):
        db = self.s.db
        db.execute(
            "CREATE TEMP TRIGGER fail BEFORE INSERT ON restore_files BEGIN SELECT RAISE(ABORT,'forced registration'); END"
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "forced registration"):
            self.s.release(self.uid, True, consent_confirmed=True)
        self.assertFalse(list(self.root.glob(".cs-*.tmp")))
        self.assertFalse(self.p.exists())
        self.assertEqual(
            db.execute("SELECT phase FROM vault_ops").fetchall(), [("isolated",)]
        )
        self.assertEqual(db.execute("SELECT * FROM restore_files").fetchall(), [])
        db.execute("DROP TRIGGER fail")
        self.s.release(self.uid, True, consent_confirmed=True)
        self.verify()

    def test_late_file(self):
        original = self.s._publish_windows

        def late(*args):
            self.p.write_bytes(b"other")
            return original(*args)

        with (
            patch.object(self.s, "_publish_windows", late),
            self.assertRaises(FileExistsError),
        ):
            self.s.release(self.uid, True, consent_confirmed=True)
        self.assertEqual(self.p.read_bytes(), b"other")
        self.assertFalse(list(self.root.glob(".cs-*.tmp")))
        self.assertEqual(next(self.s.vault_rows())[0], self.uid)
        self.assertEqual(
            self.s.db.execute("PRAGMA integrity_check").fetchone(), ("ok",)
        )
        self.p.rename(self.root / "db" / "other")
        self.s.release(self.uid, True, consent_confirmed=True)
        self.verify()


if __name__ == "__main__":
    interrupt(Path(sys.argv[1]), sys.argv[2])
