import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from security_core import Core, State, health


class CoreTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.base = Path(d.name)
        self.core = Core(self.base)
        self.assertFalse(self.core.config_error or self.core.log_error)

    def test_missing_and_invalid(self):
        self.assertTrue(self.core.notifications)
        self.core.save(False)
        self.assertFalse(Core(self.base).notifications)
        for bad in [
            "{}",
            "{",
            '{"version":1,"notifications":1}',
            '{"version":true,"notifications":true}',
            '{"version":1,"notifications":true,"x":1}',
            '{"version":1,"version":1,"notifications":true}',
            " " * 4097,
        ]:
            with self.subTest(bad=bad[:50]):
                self.core.path.write_text(bad)
                core = Core(self.base)
                self.assertIn("refusée", core.config_error)
                with self.assertRaises(PermissionError):
                    core.save(True)
                self.assertEqual(self.core.path.read_text(), bad)

    def test_denied(self):
        with patch("security_core.private", side_effect=PermissionError()):
            c = Core(self.base)
            self.assertTrue(c.config_error)
            self.assertTrue(c.log_error)
            self.assertFalse(c.emit("alert"))

    def test_full(self):
        before = self.core.path.read_bytes()
        with (
            patch("security_core.os.fsync", side_effect=OSError(28, "full")),
            self.assertRaises(OSError),
        ):
            self.core.save(False)
        self.assertEqual(before, self.core.path.read_bytes())
        with patch.object(Path, "open", side_effect=OSError(28, "full")):
            self.assertFalse(self.core.emit("alert"))
            self.assertTrue(self.core.log_error)

    def test_concurrent(self):
        with ThreadPoolExecutor(8) as pool:
            self.assertTrue(all(pool.map(self.core.emit, ["alert"] * 120)))
        rows = self.core.recent()
        self.assertEqual(sum(r[3] == "alert" for r in rows), 120)
        self.assertNotIn("alert", (self.core.root / "technical.jsonl").read_text())

    def test_rotation(self):
        self.core.LIMIT = 600
        for _ in range(25):
            self.assertTrue(self.core.emit("alert", "warning"))
        files = list(self.core.root.glob("security.jsonl*"))
        self.assertEqual(len(files), 2)
        for path in files:
            self.assertLessEqual(path.stat().st_size, 600)
            if os.name != "nt":
                self.assertFalse(path.stat().st_mode & 0o077)
            for row in path.read_text().splitlines():
                self.assertEqual(json.loads(row)["event"], "alert")
        with self.assertRaises(KeyError):
            self.core.emit("private input")
        with self.assertRaises(ValueError):
            self.core.emit("alert", "private input")
        self.assertNotIn("private input", str(self.core.recent()))

    def test_states(self):
        worker = Mock()
        worker.is_alive.return_value = True
        self.assertEqual(health(worker), State.ON)
        self.assertEqual(health(worker, ready=False), State.LOADING)
        self.assertEqual(health(None), State.OFF)
        self.assertEqual(health(None, supported=False), State.UNSUPPORTED)
        self.assertEqual(health(worker, failed=True), State.ERROR)
        worker.is_alive.return_value = False
        self.assertEqual(health(worker), State.ERROR)

    @unittest.skipUnless(os.name == "nt", "DACL Windows")
    def test_private_acl(self):
        import win32security as sec

        for path in (
            self.core.root,
            self.core.path,
            self.core.root / "technical.jsonl",
        ):
            descriptor = sec.GetNamedSecurityInfo(
                str(path),
                sec.SE_FILE_OBJECT,
                sec.DACL_SECURITY_INFORMATION | sec.OWNER_SECURITY_INFORMATION,
            )
            acl = descriptor.GetSecurityDescriptorDacl()
            self.assertEqual(acl.GetAceCount(), 1)
            self.assertEqual(acl.GetAce(0)[2], descriptor.GetSecurityDescriptorOwner())

    def test_preserve(self):
        from engine import Store

        store = Store(self.base)
        try:
            with store.db:
                store.db.execute("INSERT INTO audit(action,sha) VALUES ('old','hash')")
                store.db.execute("INSERT INTO exclusions VALUES ('test')")
                store.db.execute(
                    "INSERT INTO vault VALUES ('test','x','hash','demo',?)",
                    (b"fixture",),
                )
            before = list(store.db.iterdump())
            Core(self.base).save(False)
            self.assertEqual(before, list(store.db.iterdump()))
        finally:
            store.db.close()

    def test_ui(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        from app import App

        qt = QApplication.instance() or QApplication([])
        with patch("offline.session", side_effect=RuntimeError()):
            ui = App(self.base)
        try:
            self.assertEqual(ui.state_labels["models"].text(), State.ERROR.value)
            ui.installer = Mock()
            ui.installer.stop_event.is_set.return_value = False
            ui.installer.is_alive.return_value = True
            ui.security_events.put(("ready", 1))
            ui.poll()
            self.assertEqual(ui.state_labels["install"].text(), State.ON.value)
            ui.installer.is_alive.return_value = False
            ui.poll()
            self.assertEqual(ui.state_labels["install"].text(), State.ERROR.value)
            self.assertIn("erreur", ui.badge.text())
            ui.security_events.put(("warning", "test"))
            ui.security_events.put(("end", None))
            ui.poll()
            self.assertEqual(ui.state_labels["install"].text(), State.ERROR.value)
            ui.show_page(6)
            ui.core_events()
            self.assertGreater(ui.table_view.rowCount(), 0)
        finally:
            ui.installer = None
            ui.close()
            qt.processEvents()
