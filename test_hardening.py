import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import yara
from cryptography.fernet import InvalidToken

import engine
import protection


class Hardening(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.store = engine.Store(self.root / "private")
        self.addCleanup(self.store.db.close)
        self.file = self.root / "sample.txt"
        self.file.write_bytes(b"CyberShield harmless test")

    def test_tail(self):
        self.file.write_bytes(b"a" * 70000 + b"END-DEMO")
        pack = protection.Pack(
            {"rules": 'rule Tail {strings: $a="END-DEMO" condition: $a}'}
        )
        self.assertEqual(engine.inspect(self.file, {}, pack)[1], 85)

    def test_degraded(self):
        self.file.write_bytes(b"MZ" + bytes(500))
        exe = self.file.rename(self.root / "sample.exe")
        with patch("offline.temporal_alert", side_effect=RuntimeError):
            self.store.scan(exe, threading.Event())
        self.assertEqual(
            self.store.db.execute("SELECT score FROM results").fetchone()[0], -1
        )
        self.assertIn(
            "incomplet", self.store.db.execute("SELECT state FROM scans").fetchone()[0]
        )

    def test_alert_survives_timeout(self):
        pack = Mock(session=None)
        pack.rules.match.side_effect = yara.TimeoutError("timeout")
        _, score, reason, _ = engine.inspect(self.file, {engine.TEST: "test"}, pack)
        self.assertEqual(score, 100)
        self.assertIn("incomplet", reason)

    def test_bad_copy(self):
        self.store.db.execute(
            "CREATE TEMP TRIGGER corrupt AFTER INSERT ON vault BEGIN "
            "UPDATE vault SET payload=X'00' WHERE id=NEW.id; END"
        )
        with self.assertRaises((InvalidToken, ValueError)):
            self.store.isolate(self.file, engine.TEST, "test", consent_confirmed=True)
        self.assertEqual(
            self.store.db.execute("SELECT COUNT(*) FROM vault").fetchone()[0], 1
        )
        self.assertTrue(self.file.exists())
        record = self.store.quarantine_record(
            self.store.db.execute("SELECT id FROM quarantine_records").fetchone()[0]
        )
        self.assertEqual(record.state.value, "FAILED")

    def test_failed_restore(self):
        self.store.isolate(self.file, engine.TEST, "test", consent_confirmed=True)
        uid = self.store.db.execute("SELECT id FROM vault").fetchone()[0]
        with patch("engine.os.fsync", side_effect=OSError), self.assertRaises(OSError):
            self.store.release(uid, True, consent_confirmed=True)
        self.assertFalse(self.file.exists())
        self.assertFalse(list(self.root.glob(".cs-*.tmp")))
        self.store.release(uid, True, consent_confirmed=True)
        self.assertEqual(self.file.read_bytes(), b"CyberShield harmless test")

    def test_replaced_directory(self):
        self.store.scan(
            self.root, threading.Event(), targets=[self.root], source="Surveillance"
        )
        self.assertEqual(
            self.store.db.execute("SELECT score FROM results").fetchall(), [(-1,)]
        )

    def test_rename_burst(self):
        with patch("protection.Observer"):
            watch = protection.Watch(self.root, self.store.base)
        with patch("protection.time.monotonic", return_value=10):
            for i in range(15):
                watch.on_any_event(
                    Mock(
                        event_type="moved",
                        is_directory=False,
                        dest_path=str(self.root / str(i)),
                    )
                )
        self.assertEqual(watch.drain(False), ([], (True, False)))
        with patch("protection.time.monotonic", return_value=12):
            self.assertEqual(len(watch.drain()[0]), 15)

    def test_incident_page(self):
        from app import App, QApplication

        qt = QApplication.instance() or QApplication([])
        gui = App(self.root / "gui")
        self.addCleanup(lambda: (gui.close(), qt.processEvents()))
        gui.show_page(2)
        gui.watch = Mock(pattern="Renommages en série", degraded=False)
        gui.watch.drain.return_value = ([], (True, False))
        gui.watch.metrics.return_value = {
            "state": "ON",
            "events_received": 15,
            "paths_processed": 0,
            "events_dropped_total": 0,
            "alert_latency_p95_ms": 800,
        }
        gui.poll()
        gui.watch = None
        gui.show_page(11)
        self.assertEqual(gui.table_view.rowCount(), 1)
        gui.go_back()
        self.assertEqual(gui.page, 2)
