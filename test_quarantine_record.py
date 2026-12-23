import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from contracts import QuarantineRecord, QuarantineState, ScanReport
from engine import TEST, Store


class QuarantineRecordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.store = Store(self.root / "profile")
        self.addCleanup(self.store.db.close)
        self.file = self.root / "sample.txt"
        self.data = b"CyberShield harmless test"
        self.file.write_bytes(self.data)

    def isolate(self, *, scan_id=None):
        return self.store.isolate(
            self.file,
            TEST,
            "unit test alert",
            consent_confirmed=True,
            scan_id=scan_id,
        )

    def test_isolated_record_is_serialized_verified_and_path_free(self):
        sid = self.store.scan(
            self.file,
            threading.Event(),
            targets=(self.file,),
            source="Test contrat",
        )
        uid = self.isolate(scan_id=sid)
        record = self.store.quarantine_record(uid)
        blob = self.store.db.execute(
            "SELECT payload FROM vault WHERE id=?", (uid,)
        ).fetchone()[0]
        self.assertEqual(record.state, QuarantineState.ISOLATED)
        self.assertEqual(record.sha256, hashlib.sha256(self.data).hexdigest())
        self.assertEqual(record.copy_sha256, hashlib.sha256(blob).hexdigest())
        self.assertEqual(record.size, len(self.data))
        self.assertTrue(record.user_consent)
        self.assertTrue(record.integrity_verified)
        self.assertEqual(record.scan_report_ref, f"scan:{sid}")
        self.assertEqual(record.policy_id, "cybershield.local.scan")
        self.assertEqual(
            record.policy_fingerprint, ScanReport.from_store(self.store.db, sid).policy.fingerprint
        )
        self.assertNotIn(str(self.file), record.to_json())
        self.assertEqual(QuarantineRecord.from_json(record.to_json()), record)
        self.assertFalse(self.file.exists())
        self.assertEqual(
            [state for _, state in self.store.quarantine_history(uid)],
            ["REQUESTED", "COPYING", "COPIED", "VERIFIED", "ISOLATED"],
        )

    def test_restore_keeps_record_and_history(self):
        uid = self.isolate()
        self.store.release(uid, True, consent_confirmed=True)
        record = self.store.quarantine_record(uid)
        self.assertEqual(record.state, QuarantineState.RESTORED)
        self.assertEqual(record.restored_sha256, record.sha256)
        self.assertEqual(self.file.read_bytes(), self.data)
        self.assertFalse(list(self.store.vault_rows()))
        self.assertEqual(
            [state for _, state in self.store.quarantine_history(uid)][-2:],
            ["RESTORING", "RESTORED"],
        )

    def test_restore_refuses_existing_destination_without_overwrite(self):
        uid = self.isolate()
        existing = b"pre-existing user destination"
        self.file.write_bytes(existing)
        with self.assertRaisesRegex(FileExistsError, "Destination occupée"):
            self.store.release(uid, True, consent_confirmed=True)
        self.assertEqual(self.file.read_bytes(), existing)
        self.assertEqual(self.store.quarantine_record(uid).state, QuarantineState.ISOLATED)
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM vault WHERE id=?", (uid,)).fetchone()[0],
            1,
        )

    def test_twenty_concurrent_restorations_have_one_winner(self):
        uid = self.isolate()
        base = self.root / "profile"
        barrier = threading.Barrier(20)

        def attempt(_):
            store = Store(base)
            try:
                barrier.wait(timeout=10)
                try:
                    store.release(uid, True, consent_confirmed=True)
                    return True
                except (OSError, ValueError, sqlite3.Error):
                    return False
            finally:
                store.db.close()

        with ThreadPoolExecutor(max_workers=20) as workers:
            results = list(workers.map(attempt, range(20)))
        self.assertEqual(sum(results), 1)
        self.assertEqual(self.file.read_bytes(), self.data)
        self.assertEqual(self.store.quarantine_record(uid).state, QuarantineState.RESTORED)
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM vault WHERE id=?", (uid,)).fetchone()[0],
            0,
        )

    def test_explicit_purge_is_recorded(self):
        uid = self.isolate()
        self.store.release(uid, False, consent_confirmed=True)
        self.assertEqual(
            self.store.quarantine_record(uid).state, QuarantineState.PURGED
        )
        self.assertTrue(self.store.quarantine_history(uid))

    def test_missing_consent_refuses_without_writing_or_removing_original(self):
        with self.assertRaisesRegex(ValueError, "Consentement"):
            self.store.isolate(self.file, TEST, "alert")
        self.assertTrue(self.file.exists())
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM quarantine_records").fetchone()[0],
            0,
        )
        with self.assertRaisesRegex(ValueError, "Consentement"):
            self.store.release("a" * 32, True)

    def test_record_validation_and_transition_graph(self):
        uid = self.isolate()
        record = self.store.quarantine_record(uid)
        with self.assertRaises(FrozenInstanceError):
            record.state = QuarantineState.FAILED
        with self.assertRaisesRegex(ValueError, "Transition"):
            record.transition(QuarantineState.COPYING)
        raw = json.loads(record.to_json())
        raw["sha256"] = "0" * 63
        with self.assertRaisesRegex(ValueError, "Empreinte"):
            QuarantineRecord.from_json(json.dumps(raw))

    def test_scan_reference_must_match_real_alert(self):
        clean = self.root / "clean.txt"
        clean.write_bytes(b"not an alert")
        sid = self.store.scan(
            clean,
            threading.Event(),
            targets=(clean,),
            source="Test contrat",
        )
        self.file.write_bytes(b"different bytes")
        with self.assertRaisesRegex(ValueError, "Aucune alerte"):
            self.store.isolate(
                self.file,
                hashlib.sha256(self.file.read_bytes()).hexdigest(),
                "not from scan",
                consent_confirmed=True,
                scan_id=sid,
            )
        self.assertTrue(self.file.exists())

    def test_identifier_collision_refuses_before_copy_or_source_removal(self):
        uid = "c" * 32
        self.store.db.execute(
            "INSERT INTO vault VALUES (?,?,?,?,?)",
            (
                uid,
                str(self.root / "old.txt"),
                TEST,
                "legacy",
                self.store.cipher.encrypt(self.data),
            ),
        )
        self.store.db.commit()
        with (
            patch("engine.uuid.uuid4", return_value=SimpleNamespace(hex=uid)),
            self.assertRaisesRegex(ValueError, "Collision"),
        ):
            self.isolate()
        self.assertTrue(self.file.exists())
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM quarantine_records").fetchone()[0],
            0,
        )

    def test_concurrent_isolation_of_same_source_has_one_winner(self):
        base = self.root / "profile"

        def attempt():
            store = Store(base)
            try:
                try:
                    return store.isolate(
                        self.file,
                        TEST,
                        "concurrency test",
                        consent_confirmed=True,
                    )
                except (OSError, ValueError):
                    return None
            finally:
                store.db.close()

        with ThreadPoolExecutor(2) as workers:
            results = list(workers.map(lambda _: attempt(), range(2)))
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertFalse(self.file.exists())
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM vault").fetchone()[0], 1
        )
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM quarantine_records").fetchone()[0],
            1,
        )

    def test_vault_write_failure_keeps_original_and_records_failure(self):
        self.store.db.execute(
            "CREATE TEMP TRIGGER fail_vault BEFORE INSERT ON vault "
            "BEGIN SELECT RAISE(ABORT,'simulated full storage'); END"
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "simulated full storage"):
            self.isolate()
        self.assertEqual(self.file.read_bytes(), self.data)
        (uid,) = self.store.db.execute(
            "SELECT id FROM quarantine_records"
        ).fetchone()
        record = self.store.quarantine_record(uid)
        self.assertEqual(record.state, QuarantineState.FAILED)
        self.assertEqual(record.error, "IntegrityError")
        self.assertFalse(self.store.db.execute("SELECT 1 FROM vault WHERE id=?", (uid,)).fetchone())

    def test_legacy_vault_entry_is_not_backfilled_with_invented_record(self):
        uid = "d" * 32
        self.store.db.execute(
            "INSERT INTO vault VALUES (?,?,?,?,?)",
            (
                uid,
                str(self.root / "legacy.txt"),
                TEST,
                "legacy entry",
                self.store.cipher.encrypt(self.data),
            ),
        )
        self.store.db.execute(
            "INSERT INTO vault_ops VALUES (?, 'isolated')", (uid,)
        )
        self.store.db.commit()
        self.assertEqual(self.store.recover_quarantines(), 0)
        self.assertIsNone(self.store.quarantine_record(uid))
        self.assertEqual(next(row for row in self.store.vault_rows() if row[0] == uid)[0], uid)

    def test_interrupted_record_is_marked_recovery_required_without_file_changes(self):
        uid = self.isolate()
        self.store.release(uid, True, consent_confirmed=True)
        pending_file = self.root / "interrupted.txt"
        pending_file.write_bytes(self.data)
        pending = QuarantineRecord(
            schema_version=1,
            quarantine_id="b" * 32,
            created_at="2026-12-22T00:00:00+00:00",
            sha256=TEST,
            size=len(self.data),
            file_type="text/plain",
            state=QuarantineState.COPYING,
            storage_method="SQLite/Fernet",
            encryption_state="PENDING",
            copy_sha256=None,
            scan_id=None,
            scan_report_ref=None,
            policy_id=None,
            policy_version=None,
            policy_fingerprint=None,
            user_consent=True,
            integrity_verified=False,
        )
        self.store._create_quarantine_record(pending)
        self.assertEqual(self.store.recover_quarantines(), 1)
        self.assertEqual(
            self.store.quarantine_record(pending.quarantine_id).state,
            QuarantineState.RECOVERY_REQUIRED,
        )
        self.assertEqual(pending_file.read_bytes(), self.data)

    def test_child_process_crashes_keep_copy_and_require_recovery(self):
        script = Path(__file__).resolve()
        for stage, expected_exit, original_expected in (
            ("after-copy", 81, True),
            ("after-original-unlink", 82, False),
        ):
            with self.subTest(stage=stage):
                crash_root = self.root / stage
                crash_root.mkdir()
                profile = crash_root / "profile"
                subject = crash_root / "subject.txt"
                subject.write_bytes(self.data)
                setup = Store(profile)
                setup.db.close()
                result = subprocess.run(
                    [sys.executable, "-B", str(script), "--crash", str(crash_root), stage],
                    cwd=str(script.parent),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(result.returncode, expected_exit, result.stderr)
                reopened = Store(profile)
                try:
                    self.assertEqual(reopened.recover_quarantines(), 1)
                    (uid, raw) = reopened.db.execute(
                        "SELECT id,record_json FROM quarantine_records"
                    ).fetchone()
                    record = QuarantineRecord.from_json(raw)
                    self.assertEqual(record.state, QuarantineState.RECOVERY_REQUIRED)
                    self.assertEqual(subject.exists(), original_expected)
                    blob = reopened.db.execute(
                        "SELECT payload FROM vault WHERE id=?", (uid,)
                    ).fetchone()
                    if blob:
                        self.assertEqual(
                            hashlib.sha256(reopened.cipher.decrypt(blob[0])).hexdigest(),
                            TEST,
                        )
                    if not original_expected:
                        self.assertIsNotNone(blob)
                finally:
                    reopened.db.close()


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--crash":
    crash_root = Path(sys.argv[2])
    stage = sys.argv[3]
    subject = crash_root / "subject.txt"
    store = Store(crash_root / "profile")
    if stage == "after-copy":
        transition = store._transition_quarantine

        def stop_after_copy(uid, state, **changes):
            result = transition(uid, state, **changes)
            if state == QuarantineState.COPIED:
                os._exit(81)
            return result

        store._transition_quarantine = stop_after_copy
    elif stage == "after-original-unlink":
        unlink = Path.unlink

        def stop_after_unlink(path, *args, **kwargs):
            result = unlink(path, *args, **kwargs)
            if path == subject:
                os._exit(82)
            return result

        Path.unlink = stop_after_unlink
    store.isolate(subject, TEST, "crash test", consent_confirmed=True)
    raise SystemExit("crash hook did not fire")
elif __name__ == "__main__":
    unittest.main()
