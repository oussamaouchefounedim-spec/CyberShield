import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.fernet import InvalidToken

from contracts import EngineStatus, ScanReport, ScanRequest, ScanState
from engine import TEST, Path, Store, inspect


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # macOS temp paths may start with /var, a symlink the scanner rejects.
        self.root = Path(tmp.name).resolve()
        self.s = Store(self.root / "db")
        self.addCleanup(self.s.db.close)
        self.file = self.root / "example.txt"
        self.data = b"CyberShield harmless test"
        self.file.write_bytes(self.data)

    def test_scan(self):
        self.s.scan(self.root, threading.Event())
        self.assertEqual(
            sorted(self.s.db.execute("SELECT score FROM results")), [(-1,), (100,)]
        )

    def test_scan_contract_reports_persisted_facts(self):
        request = ScanRequest(
            root=self.file,
            targets=(self.file,),
            source="Test contrat",
        )
        sid = self.s.scan(
            request.root,
            threading.Event(),
            excluded=request.excluded,
            targets=request.targets,
            source=request.source,
        )
        report = ScanReport.from_store(self.s.db, sid)
        self.assertEqual(report.scan_id, sid)
        self.assertEqual(report.root, str(self.file.absolute()))
        self.assertEqual(report.source, "Test contrat")
        self.assertEqual(report.state, ScanState.COMPLETE)
        self.assertEqual(report.files_traversed, 1)
        self.assertEqual(report.files_analyzed, 1)
        self.assertEqual(report.results_persisted, 1)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.incomplete, 0)
        self.assertIsNotNone(report.started_at)
        self.assertIsNotNone(report.finished_at)
        self.assertIsNotNone(report.duration_ms)
        self.assertEqual(report.schema_version, 3)
        self.assertEqual(
            next(engine for engine in report.engines if engine.name == "YARA").status,
            EngineStatus.EXECUTED,
        )
        self.assertEqual(
            next(engine for engine in report.engines if engine.name == "MiniLM").status,
            EngineStatus.SKIPPED,
        )
        self.assertIn('"schema_version": 3', report.to_json())
        self.assertIsNotNone(report.policy)
        self.assertEqual(report.policy.policy_id, "cybershield.local.scan")

    def test_scan_contract_rejects_empty_source(self):
        with self.assertRaises(ValueError):
            ScanRequest(root=self.file, source=" ")

    def test_cancel(self):
        stop = threading.Event()
        stop.set()
        self.s.scan(self.root, stop)
        self.assertEqual(
            self.s.db.execute("SELECT state FROM scans").fetchone()[0], "Annulée"
        )

    def test_rules(self):
        p = self.root / "doc.pdf.exe"
        p.touch()
        self.assertEqual(inspect(p, {})[1], 60)
        self.assertEqual(inspect(self.file, {})[1], 0)

    def test_changed(self):
        self.file.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.s.isolate(self.file, TEST, "test", consent_confirmed=True)
        self.assertTrue(self.file.exists())

    def isolate(self):
        self.s.isolate(self.file, TEST, "test", consent_confirmed=True)
        self.assertFalse(self.file.exists())
        return self.s.db.execute("SELECT id FROM vault").fetchone()[0]

    def test_restore(self):
        uid = self.isolate()
        self.file.touch()
        with self.assertRaises(FileExistsError):
            self.s.release(uid, True, consent_confirmed=True)
        self.file.unlink()
        self.s.release(uid, True, consent_confirmed=True)
        self.assertEqual(self.file.read_bytes(), self.data)

    def test_integrity(self):
        uid = self.isolate()
        self.s.db.execute("UPDATE vault SET payload=?", (b"tampered",))
        with self.assertRaises(InvalidToken):
            self.s.release(uid, True, consent_confirmed=True)
        self.s.release(uid, False, consent_confirmed=True)
        self.assertFalse(self.file.exists())

    def test_interface(self):
        from app import App, QApplication

        qt = QApplication.instance() or QApplication([])
        a = App(self.root / "gui")
        self.addCleanup(lambda: (a.close(), qt.processEvents()))
        for i in range(8):
            a.show_page(i)
        a.start(self.file)
        deadline = time.monotonic() + 10
        while a.busy and time.monotonic() < deadline:
            qt.processEvents()
            time.sleep(0.01)
        self.assertEqual(a.page, 8)
        self.assertEqual(a.table_view.item(0, 0).text(), "100")
        for ext in ["pdf", "json"]:
            dest = self.root / ("report." + ext)
            with patch("app.QFileDialog.getSaveFileName", return_value=(str(dest), "")):
                a.export(ext)
            self.assertGreater(dest.stat().st_size, 100)
            if ext == "pdf":
                self.assertTrue(dest.read_bytes().startswith(b"%PDF-"))
            self.assertNotIn(str(self.root).encode(), dest.read_bytes())
        with patch.object(a, "confirm", return_value=True):
            a.table_view.selectRow(0)
            a.isolate()
            self.assertFalse(self.file.exists())
            uid = a.db.execute("SELECT id FROM vault").fetchone()[0]
            qrecord = a.store.quarantine_record(uid)
            self.assertEqual(qrecord.state.value, "ISOLATED")
            self.assertIsNotNone(qrecord.scan_id)
            self.assertEqual(qrecord.policy_id, "cybershield.local.scan")
            with patch("app.QMessageBox.information") as history_dialog:
                a.quarantine_history_view()
                history_dialog.assert_called_once()
            a.table_view.selectRow(0)
            a.release(True)
            self.assertEqual(self.file.read_bytes(), self.data)
            self.assertEqual(a.store.quarantine_record(uid).state.value, "RESTORED")

    def test_back_navigation(self):
        from app import App, QApplication

        qt = QApplication.instance() or QApplication([])
        a = App(self.root / "navigation")
        self.addCleanup(lambda: (a.close(), qt.processEvents()))
        first = a.store.scan(self.file, threading.Event())
        second = a.store.scan(self.file, threading.Event())
        self.assertTrue(a.back.isHidden())
        a.links[5].click()
        a.show_page(5)
        a.search.setText(self.file.name)
        a.table_view.selectRow(1)
        a.open_scan()
        self.assertEqual(a.sid, first)
        a.show_page(8, sid=second)
        a.back.click()
        self.assertEqual(a.sid, first)
        a.back.click()
        self.assertEqual(a.page, 5)
        self.assertEqual(a.search.text(), self.file.name)
        self.assertEqual(a.selected(), first)
        a.back.click()
        self.assertEqual(a.page, 0)
        self.assertTrue(a.back.isHidden())

    def test_yara(self):
        import protection

        self.file.write_bytes(b"CYBERSHIELD-YARA-DEMO-2026")
        self.assertEqual(inspect(self.file, {}, protection.Pack())[1], 85)

    def test_exclusion(self):
        self.s.db.execute("INSERT INTO exclusions VALUES (?)", (str(self.root),))
        self.s.scan(self.file, threading.Event())
        self.assertEqual(
            self.s.db.execute("SELECT score FROM results").fetchone()[0], -1
        )

    def test_signed_pack(self):
        import base64
        import json

        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        import protection

        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key().public_bytes_raw()

        def encode(data):
            return base64.b64encode(data).decode()

        def pack(v):
            data = json.dumps({"schema": 1, "version": v, "hashes": TEST}).encode()
            return json.dumps(
                {"payload": encode(data), "signature": encode(sk.sign(data))}
            ).encode()

        with self.assertRaises(InvalidSignature):
            protection.install(
                self.s.db,
                pack(1),
                Ed25519PrivateKey.generate().public_key().public_bytes_raw(),
            )
        for v in (1, 2):
            protection.install(self.s.db, pack(v), pk)
        with self.assertRaises(ValueError):
            protection.install(self.s.db, pack(1), pk)
        protection.rollback(self.s.db)
        self.assertEqual(protection.current(self.s.db).version, 1)

    def test_monitor(self):
        import protection

        w = protection.Watch(self.root, self.s.base)
        self.addCleanup(w.close)
        self.file.write_bytes(b"modified")
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            if self.file in w.drain()[0]:
                return
            time.sleep(0.1)
        self.fail("Aucun événement")
