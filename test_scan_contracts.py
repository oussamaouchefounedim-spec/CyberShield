import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yara

from contracts import EngineStatus, ScanReport, ScanState
from engine import Store


class ScanContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.store = Store(self.root / "profile")
        self.addCleanup(self.store.db.close)

    def scan(self, target=None, *, source="Test contrat", stop=None):
        target = Path(target or self.root / "clean.txt").absolute()
        if not target.exists():
            target.write_bytes(b"harmless test content")
        return self.store.scan(
            target,
            stop or threading.Event(),
            targets=(target,),
            source=source,
        )

    def report(self, sid):
        return ScanReport.from_store(self.store.db, sid)

    def test_partial_scan_reports_uninterpretable_pe(self):
        sample = self.root / "sample.exe"
        sample.write_bytes(b"MZ" + bytes(510))
        report = self.report(self.scan(sample))
        self.assertEqual(report.state, ScanState.PARTIAL)
        self.assertEqual(report.incomplete, 1)
        ember = next(engine for engine in report.engines if engine.name == "EMBER")
        self.assertEqual(ember.status, EngineStatus.NOT_AVAILABLE)
        self.assertTrue(ember.reason)

    def test_fatal_scan_failure_is_failed_and_persisted(self):
        with (
            patch("engine._inspect", side_effect=RuntimeError("unexpected engine bug")),
            self.assertRaisesRegex(RuntimeError, "unexpected engine bug"),
        ):
            self.scan()
        # Fatal failure still leaves the identifier available in SQLite.
        sid = self.store.db.execute("SELECT max(id) FROM scans").fetchone()[0]
        report = self.report(sid)
        self.assertEqual(report.state, ScanState.FAILED)
        self.assertTrue(any("Erreur fatale" in limit for limit in report.limits))

    def test_cancelled_scan_is_not_reported_complete(self):
        stop = threading.Event()
        stop.set()
        report = self.report(self.scan(stop=stop))
        self.assertEqual(report.state, ScanState.CANCELLED)
        self.assertEqual(report.files_traversed, 0)
        self.assertTrue(
            all(engine.status == EngineStatus.CANCELLED for engine in report.engines)
        )

    def test_late_cancel_after_last_target_does_not_relabel_completed_work(self):
        import engine

        stop = threading.Event()
        original_inspect = engine._inspect

        def finish_then_cancel(*args, **kwargs):
            result = original_inspect(*args, **kwargs)
            stop.set()
            return result

        target = self.root / "last-target.txt"
        target.write_bytes(b"complete before cancel")
        with patch("engine._inspect", side_effect=finish_then_cancel):
            sid = self.store.scan(
                target,
                stop,
                targets=(target,),
                source="Test fin de scan",
            )
        self.assertEqual(self.report(sid).state, ScanState.COMPLETE)

    def test_missing_pack_is_not_available_and_partial(self):
        from unittest.mock import patch

        target = self.root / "without-pack.txt"
        target.write_bytes(b"ordinary text")
        with patch("protection.current", return_value=None):
            report = self.report(self.scan(target))
        self.assertEqual(report.state, ScanState.PARTIAL)
        self.assertEqual(
            next(engine for engine in report.engines if engine.name == "YARA").status,
            EngineStatus.NOT_AVAILABLE,
        )

    def test_yara_timeout_is_reported_at_real_call_site(self):
        from unittest.mock import patch

        def timeout(**_kwargs):
            raise yara.TimeoutError("controlled timeout")

        pack = SimpleNamespace(
            version=12,
            signatures=set(),
            rules=SimpleNamespace(match=timeout),
            session=None,
        )
        target = self.root / "timeout.txt"
        target.write_bytes(b"plain content")
        with patch("protection.current", return_value=pack):
            report = self.report(self.scan(target))
        yara_report = next(engine for engine in report.engines if engine.name == "YARA")
        self.assertEqual(yara_report.status, EngineStatus.TIMEOUT)
        self.assertIn("controlled timeout", yara_report.reason)
        self.assertEqual(report.state, ScanState.PARTIAL)

    def test_yara_failure_is_not_reported_as_success(self):
        def fail(**_kwargs):
            raise yara.Error("controlled rule failure")

        pack = SimpleNamespace(
            version=12,
            signatures=set(),
            rules=SimpleNamespace(match=fail),
            session=None,
        )
        target = self.root / "failed-rule.txt"
        target.write_bytes(b"plain content")
        with patch("protection.current", return_value=pack):
            report = self.report(self.scan(target))
        yara_report = next(engine for engine in report.engines if engine.name == "YARA")
        self.assertEqual(yara_report.status, EngineStatus.FAILED)
        self.assertIn("controlled rule failure", yara_report.reason)
        self.assertEqual(report.state, ScanState.PARTIAL)

    def test_read_error_is_partial_error(self):
        from unittest.mock import patch

        target = self.root / "read-error.txt"
        target.write_bytes(b"harmless")
        with patch("engine._inspect", side_effect=PermissionError("read denied")):
            report = self.report(self.scan(target))
        self.assertEqual(report.state, ScanState.PARTIAL)
        self.assertEqual(report.errors, 1)
        self.assertEqual(report.entries[0].status, "error")
        self.assertTrue(any("read denied" in item for item in report.limits))

    def test_file_modified_during_read_is_partial_error(self):
        import scan_io

        target = self.root / "racing.txt"
        target.write_bytes(b"original contents")
        original_regular = scan_io._regular_state
        calls = 0

        def mutate_at_post_read_check(path):
            nonlocal calls
            if Path(path) == target:
                calls += 1
                if calls == 2:
                    target.write_bytes(b"changed contents")
            return original_regular(path)

        with patch("scan_io._regular_state", side_effect=mutate_at_post_read_check):
            report = self.report(self.scan(target))
        self.assertEqual(calls, 2)
        self.assertEqual(report.state, ScanState.PARTIAL)
        self.assertEqual(report.errors, 1)
        self.assertIn("Fichier modifié", report.entries[0].reason)

    def test_multiple_results_and_findings_are_counted(self):
        positive = self.root / "match.txt"
        positive.write_bytes(b"CyberShield harmless test")
        clean = self.root / "clean-multiple.txt"
        clean.write_bytes(b"no indicator")
        sid = self.store.scan(
            positive,
            threading.Event(),
            targets=(positive, clean),
            source="Test multiple",
        )
        report = self.report(sid)
        self.assertEqual(report.files_traversed, 2)
        self.assertEqual(report.results_persisted, 2)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(len(report.entries), 2)

    def test_legacy_history_is_read_without_inventing_telemetry(self):
        sid = self.scan()
        self.store.db.execute("DELETE FROM scan_contracts WHERE scan=?", (sid,))
        self.store.db.commit()
        report = self.report(sid)
        self.assertEqual(report.schema_version, 1)
        self.assertIsNone(report.finished_at)
        self.assertIsNone(report.duration_ms)
        self.assertEqual(report.state, ScanState.COMPLETE)
        self.assertTrue(all(engine.status == EngineStatus.UNKNOWN for engine in report.engines))

    def test_schema_addition_keeps_history_and_new_reports_versioned(self):
        sid = self.scan()
        rows_before = self.store.db.execute("SELECT count(*) FROM results").fetchone()[0]
        self.store.db.close()
        legacy_db = sqlite3.connect(self.root / "profile" / "local.db")
        legacy_db.execute("DROP TABLE scan_contracts")
        legacy_db.commit()
        legacy_db.close()
        self.store = Store(self.root / "profile")
        self.assertEqual(self.report(sid).schema_version, 1)
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM results WHERE scan=?", (sid,)).fetchone()[0],
            rows_before,
        )
        sid2 = self.scan(self.root / "second.txt")
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM results WHERE scan=?", (sid,)).fetchone()[0],
            rows_before,
        )
        self.assertEqual(self.report(sid2).schema_version, 3)
        self.store.db.close()

    def test_unexpected_in_progress_scan_is_recovered_as_failed(self):
        from app import App, QApplication

        qt = QApplication.instance() or QApplication([])
        profile = self.root / "recovery-profile"
        store = Store(profile)
        sid = store.db.execute(
            "INSERT INTO scans(root,state) VALUES(?, 'En cours')",
            (str(self.root),),
        ).lastrowid
        store.db.execute("INSERT INTO metadata VALUES(?,?,?)", (sid, 0, "test"))
        store.db.execute(
            "INSERT INTO scan_contracts("
            "scan,schema_version,started_at,finished_at,target_type,state,"
            "files_traversed,files_analyzed,results_persisted,excluded,errors,"
            "incomplete,limits_json,duration_ms,engines_json) "
            "VALUES(?,2,?,?,?,'UNKNOWN',0,0,0,0,0,0,'[]',NULL,'[]')",
            (sid, "2026-01-01T00:00:00+00:00", None, "directory"),
        )
        store.db.commit()
        store.db.close()
        app = App(profile)
        try:
            report = ScanReport.from_store(app.db, sid)
            self.assertEqual(report.state, ScanState.FAILED)
            self.assertIsNotNone(report.finished_at)
            self.assertIn("précédente", report.limits[0])
        finally:
            app.close()
            qt.processEvents()

    def test_json_serialization_is_stable_and_complete(self):
        report = self.report(self.scan())
        parsed = json.loads(report.to_json())
        self.assertEqual(parsed["schema_version"], 3)
        self.assertEqual(parsed["state"], "COMPLETE")
        self.assertIn("engines", parsed)
        self.assertIn("entries", parsed)

    def test_json_and_pdf_exports_share_scan_facts_and_redact_profile_path(self):
        from app import QApplication, export_report

        self.qt = QApplication.instance() or QApplication([])
        report = self.report(self.scan())
        json_path = self.root / "export.json"
        pdf_path = self.root / "export.pdf"
        export_report(self.store.db, report.scan_id, json_path, "json")
        export_report(self.store.db, report.scan_id, pdf_path, "pdf")
        exported = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(exported["rapport"]["state"], report.state.value)
        self.assertEqual(exported["rapport"]["duration_ms"], report.duration_ms)
        self.assertEqual(exported["rapport"]["results_persisted"], report.results_persisted)
        self.assertNotIn(str(self.root), json_path.read_text(encoding="utf-8"))
        self.assertGreater(pdf_path.stat().st_size, 500)

    def test_ui_summary_matches_persisted_report(self):
        from PySide6.QtWidgets import QLabel

        from app import App, QApplication

        qt = QApplication.instance() or QApplication([])
        app = App(self.root / "ui-profile")
        try:
            app.show()
            target = self.root / "ui-file.txt"
            target.write_bytes(b"ui contract")
            app.start(target)
            deadline = time.monotonic() + 10
            while app.busy and time.monotonic() < deadline:
                qt.processEvents()
                time.sleep(0.01)
            report = ScanReport.from_store(app.db, app.sid)
            texts = [widget.text() for widget in app.body.findChildren(QLabel)]
            self.assertTrue(any(f"État {report.state.value}" in text for text in texts))
            for engine in report.engines:
                self.assertTrue(any(engine.name in text and engine.status.value in text for text in texts))
        finally:
            app.close()
            qt.processEvents()


if __name__ == "__main__":
    unittest.main()
