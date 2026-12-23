"""D1–D7 regression cases. All test inputs are local, temporary notes."""

import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import app
import assistant_ai
import engine
import offline
import protection


class Lot01(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.base = self.root / "db"
        self.s = engine.Store(self.base)
        self.addCleanup(self.s.db.close)
        self.p = self.root / "note.txt"
        self.p.write_bytes(b"CyberShield harmless test")

    def gui(self):
        qt = app.QApplication.instance() or app.QApplication([])
        gui = app.App(self.base)
        gui.timer.stop()
        gui.monitor.stop()
        self.addCleanup(lambda: (gui.close(), qt.processEvents()))
        return gui

    def isolate(self):
        self.s.isolate(self.p, engine.TEST, "demo")
        return next(self.s.vault_rows())[0]

    def test_d1_no_inference(self):
        for name, data in [
            ("partial.exe", b"MZ" + bytes(500)),
            ("empty.dll", b""),
            ("partial.bin", b"MZ"),
        ]:
            p = self.root / name
            p.write_bytes(data)
            with self.subTest(name=name), patch("offline.session") as sess:
                self.assertIsNone(offline.temporal_alert(data))
                result = engine.inspect(p, {}, protection.Pack())
                sess.assert_not_called()
                self.assertEqual(result[1], -1)
                self.assertIn("non exécuté", result[2])
        self.assertEqual(engine.inspect(self.p, {}, protection.Pack())[1], 0)

    def test_d3_late_close(self):
        uid = self.isolate()
        original = os.fdopen

        class Late:
            def __init__(self, *args, **kwargs):
                self.stream = original(*args, **kwargs)

            def __enter__(self):
                return self.stream

            def __exit__(self, *args):
                self.stream.close()
                raise OSError("late close")

        with patch("engine.os.fdopen", Late), self.assertRaises(OSError):
            self.s.release(uid, True)
        self.assertFalse(list(self.root.glob(".cs-*.tmp")))
        self.assertFalse(self.p.exists())
        self.s.release(uid, True)
        self.assertEqual(self.p.read_bytes(), b"CyberShield harmless test")

    def test_d3_retry_after_denied_cleanup(self):
        uid = self.isolate()
        with (
            patch("engine.os.fsync", side_effect=OSError),
            patch.object(Path, "unlink", side_effect=PermissionError),
            self.assertRaises(PermissionError),
        ):
            self.s.release(uid, True)
        self.assertEqual(len(list(self.root.glob(".cs-*.tmp"))), 1)
        other = self.root / (".cs-" + "a" * 32 + ".tmp")
        other.write_text("other")
        self.assertEqual(self.s.recover_restores(), 0)
        self.assertEqual(list(self.root.glob(".cs-*.tmp")), [other])
        self.assertEqual(next(self.s.vault_rows())[0], uid)

    def test_d4_original_retained(self):
        with (
            patch.object(Path, "unlink", side_effect=PermissionError),
            self.assertRaises(PermissionError),
        ):
            self.isolate()
        self.assertTrue(self.p.exists())
        self.assertIn("non confirmée", next(self.s.vault_rows())[1])

    def test_d4_publish_before_db_failure(self):
        uid = self.isolate()
        self.s.db.execute(
            "CREATE TEMP TRIGGER fail BEFORE DELETE ON vault BEGIN SELECT RAISE(ABORT,'test'); END"
        )
        with self.assertRaises(sqlite3.Error):
            self.s.release(uid, True)
        self.assertEqual(self.p.read_bytes(), b"CyberShield harmless test")
        other = engine.Store(self.base)
        self.addCleanup(other.db.close)
        self.assertIn("confirmer", next(other.vault_rows())[1])
        before = self.p.stat()
        other.release(uid, True)
        self.assertTrue(os.path.samestat(before, self.p.stat()))
        self.assertEqual(list(other.vault_rows()), [])

    def test_d5_locked_restart(self):
        writer = engine.IncidentWriter(self.base)
        self.addCleanup(writer.close)
        self.s.db.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        self.assertTrue(writer.submit("Surveillance · test"))
        self.assertLess(time.monotonic() - start, 0.3)
        self.assertTrue(writer.close())
        self.s.db.rollback()
        reopened = engine.IncidentWriter(self.base)
        self.addCleanup(reopened.close)
        until = time.monotonic() + 4
        while (
            not self.s.db.execute("SELECT count(*) FROM incident_ids").fetchone()[0]
            and time.monotonic() < until
        ):
            time.sleep(0.02)
        self.assertEqual(
            self.s.db.execute("SELECT action FROM audit").fetchall(),
            [("Surveillance · test",)],
        )

    def test_d2_reports(self):
        bad = self.root / "bad.exe"
        bad.write_bytes(b"MZ")
        missing = self.root / "private-name"
        sid = self.s.scan(
            self.root,
            threading.Event(),
            excluded=[self.p],
            targets=[bad, missing, self.p],
        )
        row = self.s.db.execute(app.STATS + "GROUP BY s.id").fetchone()
        self.assertEqual(row[4:], (0, 0, 1, 2, 0))
        report = self.root / "report.json"
        app.export_report(self.s.db, sid, report, "json")
        text = report.read_text("utf8")
        self.assertNotIn("private-name", text)
        self.assertIn("2 incomplets", json.loads(text)["bilan"])
        self.assertIn("non exécuté", text)
        qt = app.QApplication.instance() or app.QApplication([])
        pdf = self.root / "report.pdf"
        app.export_report(self.s.db, sid, pdf, "pdf")
        pdf_bytes = pdf.read_bytes()
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        with self.assertRaises(FileExistsError):
            app.export_report(self.s.db, sid, pdf, "pdf")
        self.assertEqual(pdf.read_bytes(), pdf_bytes)
        self.assertIn(
            "2 contrôles incomplets", assistant_ai.context(self.s.db, 3, sid, None)
        )

    def test_d2_notification(self):
        gui = self.gui()
        gui.notifications = True
        with (
            patch("app.QSystemTrayIcon.supportsMessages", return_value=True),
            patch.object(gui.tray, "isVisible", return_value=True),
            patch.object(gui.tray, "showMessage") as msg,
        ):
            gui.security_events.put(
                (
                    "batch",
                    (1, [(-1, "a", "Exclu", "excluded"), (-1, "b", "test", "partial")]),
                )
            )
            gui.poll_security()
            self.assertEqual((gui.skipped, gui.partial_count), (1, 1))
            self.assertIn("incomplet", msg.call_args.args[1])

    def test_d6_live_refresh(self):
        gui = self.gui()
        gui.show_page(11)
        gui.search.setText("série")
        gui.notifications = True
        gui.watch = Mock(pattern="Renommages en série")
        gui.watch.drain.return_value = ([], (True, False))
        with (
            patch("app.QSystemTrayIcon.supportsMessages", return_value=True),
            patch.object(gui.tray, "isVisible", return_value=True),
            patch.object(gui.tray, "showMessage") as msg,
        ):
            gui.poll()
            msg.assert_called_once()
        gui.watch = None
        self.assertEqual(gui.table_view.rowCount(), 1)
        self.assertEqual(gui.search.text(), "série")
        gui.table_view.selectRow(0)
        uid = gui.selected()
        gui.incident_writer.submit("Surveillance · autre série")
        gui.poll()
        self.assertEqual(gui.selected(), uid)
        gui.show_page(2)
        gui.tray.messageClicked.emit()
        self.assertEqual(gui.page, 11)

    def test_d7_two_categories(self):
        with patch("protection.Observer"):
            watch = protection.Watch(self.root, self.base)

        def feed(kind, i):
            watch.on_any_event(
                Mock(
                    event_type=kind,
                    is_directory=False,
                    dest_path=str(self.root / str(i)),
                )
            )

        with patch("protection.time.monotonic", return_value=10):
            for i in range(50):
                feed("modified", 0)
            for i in range(14):
                feed("moved", i)
            self.assertFalse(watch.drain(False)[1][0])
            feed("moved", 14)
            self.assertTrue(watch.drain(False)[1][0])
            for i in range(20):
                feed("deleted", i)
            self.assertTrue(watch.drain(False)[1][0])
            self.assertIn("Suppressions", watch.pattern)
            self.assertFalse(watch.pending)

    def test_d4_changed_restoration(self):
        uid = self.isolate()
        original = self.s._cleanup_restore

        def altered(key, dest):
            original(key, dest)
            if dest.exists():
                dest.write_bytes(b"x" * dest.stat().st_size)

        with (
            patch.object(self.s, "_cleanup_restore", altered),
            self.assertRaises(ValueError),
        ):
            self.s.release(uid, True)
        self.assertEqual(next(self.s.vault_rows())[0], uid)

    def test_d5_live_lock_no_duplicate(self):
        gui = self.gui()
        gui.show_page(11)
        gui.watch = Mock(pattern="Renommages en série")
        gui.watch.drain.return_value = ([], (True, False))
        self.s.db.execute("BEGIN IMMEDIATE")
        try:
            start = time.monotonic()
            gui.poll()
            self.assertLess(time.monotonic() - start, 1)
            self.assertEqual(gui.table_view.rowCount(), 1)
            self.assertIn("attente", gui.table_view.item(0, 1).text())
        finally:
            gui.watch = None
            self.s.db.rollback()
        until = time.monotonic() + 3
        while gui.incident_writer.snapshot() and time.monotonic() < until:
            time.sleep(0.02)
        gui.poll()
        self.assertEqual(gui.table_view.rowCount(), 1)
        self.assertNotIn("attente", gui.table_view.item(0, 1).text())
        self.assertEqual(
            self.s.db.execute("SELECT COUNT(*) FROM incident_ids").fetchone()[0], 1
        )

    def test_d7_notifications_grouped_without_losing_log(self):
        gui = self.gui()
        gui.notifications = True
        gui.watch = Mock(pattern="Renommages en série")
        gui.watch.drain.return_value = ([], (True, False))
        with (
            patch("app.QSystemTrayIcon.supportsMessages", return_value=True),
            patch.object(gui.tray, "isVisible", return_value=True),
            patch.object(gui.tray, "showMessage") as msg,
        ):
            gui.poll()
            gui.poll()
            gui.watch.pattern = "Suppressions en série"
            gui.poll()
            self.assertEqual(msg.call_count, 2)
            self.assertEqual(len(gui.incident_rows()), 3)
        gui.watch = None
