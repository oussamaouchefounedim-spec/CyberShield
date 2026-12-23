import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_d6_notifications as base
from cryptography.fernet import Fernet
from PySide6.QtCore import QTimer
from vault_review import digest, review_offline

import app
from engine import TEST, Store


class Vault(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.db = root / "db" / "local.db"
        self.store = Store(self.db.parent)
        self.addCleanup(self.store.db.close)
        note = root / "secret-fixture.txt"
        note.write_bytes(b"CyberShield harmless test")
        self.store.isolate(note, TEST, "test")

    def check(self, status, cipher=None):
        self.store.db.commit()
        self.store.db.close()
        key = self.db.parent / "key"
        before = (digest(self.db.read_bytes()), digest(key.read_bytes()))
        result = review_offline(self.db, cipher or self.store.cipher)
        self.assertEqual(result["status"], status, result)
        self.assertNotIn("secret-fixture", str(result))
        self.assertTrue(before == (digest(self.db.read_bytes()), digest(key.read_bytes())))
        return result

    def test_clean(self):
        self.assertEqual(self.check("PASS")["checked"], 1)

    def test_bad_key(self):
        self.assertEqual(self.check("FAIL", Fernet(Fernet.generate_key()))["invalid"], 1)

    def test_bad_payload(self):
        self.store.db.execute("UPDATE vault SET payload=x'01'")
        self.check("FAIL")

    def test_missing_blob(self):
        self.store.db.execute("UPDATE vault SET payload=NULL")
        self.check("FAIL")

    def test_orphan(self):
        self.store.db.execute("DELETE FROM vault")
        self.check("FAIL")

    def test_schema(self):
        self.store.db.execute("DROP TABLE restore_files")
        self.check("FAIL")

    def test_missing_and_live(self):
        for p in (self.db, self.db.with_name("absent")):
            self.assertEqual(review_offline(p, self.store.cipher)["status"], "BLOCKED")


class FinalNotifications(unittest.TestCase):
    setUpClass = classmethod(base.D6.setUpClass.__func__)
    setUp = base.D6.setUp
    close = base.D6.close
    emit = base.D6.emit
    only = base.D6.only
    durable = base.D6.durable

    def test_session(self):
        self.emit("Renommages secret-fixture")
        self.assertNotIn("secret-fixture", str(self.send.call_args))
        first = self.send.call_args.kwargs["incident_id"]
        self.emit("Suppressions B")
        second = self.send.call_args.kwargs["incident_id"]
        tray = self.g.tray
        with patch.object(app.QSystemTrayIcon, "show"), patch.object(
            app.QSystemTrayIcon, "isVisible", return_value=True
        ), patch.object(app.QSystemTrayIcon, "showMessage", return_value=None):
            for uid in (first, second):
                app.IncidentTray.showMessage(tray, "T", "M", 0, 0, incident_id=uid)
                self.assertFalse(tray.senders[uid].findChildren(QTimer))
            for age, uid in ((301, first), (601, second), (1801, first)):
                with patch("time.monotonic", return_value=100000 + age):
                    tray.senders[uid].messageClicked.emit()
                    self.qt.processEvents()
                    self.only(uid)
            for i in range(31):
                app.IncidentTray.showMessage(tray, "T", "M", 0, 0, incident_id=str(i))
            self.assertEqual(len(tray.senders), 32)
            self.assertNotIn(first, tray.senders)
            tray.senders[second].messageClicked.emit()
            self.only(second)

    def test_failures(self):
        for error in (TimeoutError(), PermissionError(), object()):
            self.send.side_effect = [error]
            self.emit()
            self.assertTrue(self.g.delivery_warning.isVisible())
        self.durable(3)

    def test_reload_by_id(self):
        self.emit()
        uid = self.send.call_args.kwargs["incident_id"]
        self.g.watch = None
        self.g.close()
        self.qt.processEvents()
        self.g = app.App(self.root)
        self.g.monitor.stop()
        self.g.timer.stop()
        self.g.open_notification(uid)
        self.qt.processEvents()
        self.only(uid)

    def test_ambiguous(self):
        self.send.return_value = object()
        self.emit()
        self.emit()
        self.send.assert_called_once()
        self.assertTrue(self.g.delivery_warning.isVisible())
        self.durable(2)
