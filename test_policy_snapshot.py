import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch

from contracts import (
    PolicySetting,
    PolicySnapshot,
    ScanReport,
    ScanRequest,
    ScanState,
)
from engine import Store


class PolicySnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.profile = self.root / "profile"
        self.store = Store(self.profile)
        self.addCleanup(self.store.db.close)
        self.target = self.root / "subject.txt"
        self.target.write_bytes(b"policy snapshot test")

    def capture(self, *, excluded=(), source="Manuelle"):
        return self.store.prepare_policy_snapshot(
            self.root,
            excluded=excluded,
            targets=(self.target,),
            source=source,
        )

    def scan_with(self, snapshot, *, excluded=(), source="Manuelle"):
        return self.store.scan(
            self.root,
            threading.Event(),
            excluded=excluded,
            targets=(self.target,),
            source=source,
            policy_snapshot=snapshot,
        )

    def test_default_snapshot_matches_effective_engine_constants(self):
        snapshot = self.capture()
        values = {setting.name: setting.value for setting in snapshot.settings}
        self.assertEqual(snapshot.policy_id, "cybershield.local.scan")
        self.assertEqual(snapshot.policy_version, 3)
        self.assertEqual(values["scan.max_file_bytes"], 64 * 1024**2)
        self.assertEqual(values["scan.max_entries"], 100_000)
        self.assertEqual(values["yara.timeout_seconds"], 2)
        self.assertEqual(values["scan.file_workers"], 1)
        self.assertFalse(values["filesystem.follow_symlinks"])
        self.assertTrue(values["archives.decompress"])
        self.assertEqual(values["archives.max_archive_bytes"], 64 * 1024**2)
        self.assertEqual(values["archives.max_member_bytes"], 16 * 1024**2)
        self.assertEqual(values["archives.max_total_bytes"], 64 * 1024**2)
        self.assertEqual(values["archives.max_entries"], 1024)
        self.assertEqual(values["archives.max_depth"], 3)
        self.assertNotIn("MiniLM", {engine.name for engine in snapshot.engines})
        self.assertEqual(len(snapshot.fingerprint), 64)

    def test_fingerprint_is_reproducible_and_excludes_snapshot_timestamp(self):
        first = self.capture()
        later = replace(first, created_at="2026-12-22T12:00:00+00:00")
        self.assertNotEqual(first.created_at, later.created_at)
        self.assertEqual(first.fingerprint, later.fingerprint)
        self.assertEqual(PolicySnapshot.from_json(first.to_json()), first)

    def test_serialized_fingerprint_tampering_is_rejected(self):
        raw = json.loads(self.capture().to_json())
        raw["fingerprint"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Empreinte"):
            PolicySnapshot.from_json(json.dumps(raw))

    def test_policy_is_immutable(self):
        snapshot = self.capture()
        with self.assertRaises(FrozenInstanceError):
            snapshot.policy_version = 2

    def test_unknown_policy_version_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Version"):
            replace(self.capture(), policy_version=4)

    def test_legacy_policy_snapshot_remains_readable(self):
        snapshot = self.capture()
        legacy = replace(
            snapshot,
            policy_version=1,
            engines=tuple(item for item in snapshot.engines if item.name != "Archives"),
            settings=tuple(
                replace(setting, value=False)
                if setting.name == "archives.decompress"
                else replace(
                    setting,
                    value="regular files; maximum size applies; no archive expansion",
                )
                if setting.name == "scan.format_scope"
                else setting
                for setting in snapshot.settings
                if setting.name != "scan.max_entries"
                and not setting.name.startswith("archives.max_")
                and setting.name not in {"archives.timeout_seconds", "archives.xz_memory_bytes"}
            ),
        )
        self.assertEqual(PolicySnapshot.from_json(legacy.to_json()), legacy)
        context = self.store._prepared_policy_context
        self.store._prepared_policy_context = replace(context, snapshot=legacy)
        sid = self.scan_with(legacy)
        self.assertEqual(ScanReport.from_store(self.store.db, sid).state, ScanState.COMPLETE)

    def test_directory_entry_budget_records_partial_instead_of_clean(self):
        import engine

        folder = self.root / "many-files"
        folder.mkdir()
        for index in range(3):
            (folder / f"sample-{index}.txt").write_text("synthetic", encoding="utf-8")

        with patch.object(engine, "MAX_SCAN_ENTRIES", 2):
            snapshot = self.store.prepare_policy_snapshot(
                self.root, targets=(folder,)
            )
            self.assertEqual(
                {setting.name: setting.value for setting in snapshot.settings}[
                    "scan.max_entries"
                ],
                2,
            )
            sid = self.store.scan(
                self.root,
                threading.Event(),
                targets=(folder,),
                policy_snapshot=snapshot,
            )

        report = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(report.state, ScanState.PARTIAL)
        self.assertEqual(report.files_traversed, 1)
        self.assertTrue(any("Limite de parcours atteinte" in item for item in report.limits))

    def test_unknown_parameter_is_rejected(self):
        snapshot = self.capture()
        with self.assertRaisesRegex(ValueError, "inconnu"):
            replace(
                snapshot,
                settings=(*snapshot.settings, PolicySetting("scan.magic", 7)),
            )

    def test_excessive_or_ineffective_limits_are_rejected(self):
        snapshot = self.capture()
        settings = tuple(
            replace(setting, value=64 * 1024**2 + 1)
            if setting.name == "scan.max_file_bytes"
            else setting
            for setting in snapshot.settings
        )
        with self.assertRaisesRegex(ValueError, "Limite"):
            replace(snapshot, settings=settings)

    def test_mandatory_engine_cannot_be_disabled(self):
        snapshot = self.capture()
        engines = tuple(
            replace(engine, authorized=False) if engine.name == "SHA-256" else engine
            for engine in snapshot.engines
        )
        with self.assertRaisesRegex(ValueError, "désactiver"):
            replace(snapshot, engines=engines)

    def test_relative_or_parent_traversal_exclusion_is_rejected(self):
        snapshot = self.capture()
        settings = tuple(
            replace(setting, value=("../outside",))
            if setting.name == "exclusions.request"
            else setting
            for setting in snapshot.settings
        )
        with self.assertRaisesRegex(ValueError, "Exclusion dangereuse"):
            replace(snapshot, settings=settings)

    def test_custom_signature_is_reflected_and_applied(self):
        digest = hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.store.db.execute("INSERT INTO signatures VALUES(?)", (digest,))
        self.store.db.commit()
        snapshot = self.capture()
        values = {setting.name: setting.value for setting in snapshot.settings}
        self.assertEqual(values["signatures.local_count"], 1)
        self.assertNotEqual(
            values["signatures.local_sha256"], hashlib.sha256(b"").hexdigest()
        )
        sid = self.scan_with(snapshot)
        report = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(report.state, ScanState.COMPLETE)
        self.assertEqual(report.findings[0].reason, "Signature locale")
        self.assertEqual(report.policy.fingerprint, snapshot.fingerprint)

    def test_custom_exclusion_changes_policy_and_is_applied(self):
        first = self.capture()
        self.store.db.execute("INSERT INTO exclusions VALUES(?)", (str(self.root),))
        self.store.db.commit()
        second = self.capture()
        self.assertNotEqual(first.fingerprint, second.fingerprint)
        sid = self.scan_with(second)
        report = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(report.state, ScanState.PARTIAL)
        self.assertEqual(report.excluded, 1)
        self.assertEqual(report.policy.fingerprint, second.fingerprint)

    def test_request_exclusion_is_serialized_as_path_text_and_applied(self):
        snapshot = self.capture(excluded=(self.target,))
        values = {setting.name: setting.value for setting in snapshot.settings}
        self.assertEqual(values["exclusions.request"], (str(self.target),))
        sid = self.scan_with(snapshot, excluded=(self.target,))
        report = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(report.excluded, 1)
        self.assertEqual(report.policy.fingerprint, snapshot.fingerprint)

    def test_two_scans_persist_different_policy_fingerprints(self):
        first = self.capture()
        first_sid = self.scan_with(first)
        self.store.db.execute("INSERT INTO signatures VALUES(?)", ("a" * 64,))
        self.store.db.commit()
        second = self.capture()
        second_sid = self.scan_with(second)
        first_report = ScanReport.from_store(self.store.db, first_sid)
        second_report = ScanReport.from_store(self.store.db, second_sid)
        self.assertNotEqual(first_report.policy.fingerprint, second_report.policy.fingerprint)
        self.assertEqual(first_report.policy.fingerprint, first.fingerprint)
        self.assertEqual(second_report.policy.fingerprint, second.fingerprint)

    def test_configuration_change_mid_scan_does_not_change_snapshot(self):
        snapshot = self.capture()
        import engine

        original_inspect = engine._inspect

        def mutate_policy_during_file_scan(*args, **kwargs):
            self.store.db.execute("INSERT INTO exclusions VALUES(?)", (str(self.root),))
            self.store.db.commit()
            return original_inspect(*args, **kwargs)

        with patch("engine._inspect", side_effect=mutate_policy_during_file_scan):
            sid = self.scan_with(snapshot)
        report = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(report.policy.fingerprint, snapshot.fingerprint)
        self.assertEqual(report.policy.settings, snapshot.settings)
        self.assertEqual(report.excluded, 0)
        self.assertEqual(report.state, ScanState.COMPLETE)

    def test_scan_request_v2_must_reference_exact_policy(self):
        snapshot = self.capture()
        request = ScanRequest(
            self.root,
            targets=(self.target,),
            schema_version=2,
            policy_id=snapshot.policy_id,
            policy_version=snapshot.policy_version,
            policy_fingerprint=snapshot.fingerprint,
        )
        self.assertEqual(request.policy_fingerprint, snapshot.fingerprint)
        with self.assertRaisesRegex(ValueError, "Référence de politique"):
            ScanRequest(self.root, schema_version=2)
        with self.assertRaisesRegex(ValueError, "requièrent"):
            ScanRequest(self.root, policy_id=snapshot.policy_id)

    def test_scan_report_and_public_export_reference_policy_without_paths(self):
        snapshot = self.capture()
        report = ScanReport.from_store(self.store.db, self.scan_with(snapshot))
        self.assertEqual(report.schema_version, 3)
        self.assertEqual(report.policy.policy_id, snapshot.policy_id)
        public = report.to_dict(redact_paths=True)
        policy = public["policy"]
        self.assertEqual(policy["fingerprint"], snapshot.fingerprint)
        for setting in policy["settings"]:
            if setting["name"].startswith("exclusions."):
                self.assertTrue(setting["value"]["paths_redacted"])
        self.assertNotIn(str(self.profile), json.dumps(public))

    def test_legacy_scanreport_v2_remains_readable_without_policy(self):
        sid = self.store.db.execute(
            "INSERT INTO scans(root,state) VALUES(?, 'Terminée')", (str(self.root),)
        ).lastrowid
        self.store.db.execute("INSERT INTO metadata VALUES(?,?,?)", (sid, 0, "old"))
        self.store.db.execute(
            "INSERT INTO scan_contracts("
            "scan,schema_version,started_at,finished_at,target_type,state,"
            "files_traversed,files_analyzed,results_persisted,excluded,errors,"
            "incomplete,limits_json,duration_ms,engines_json) "
            "VALUES(?,2,'2026-01-01T00:00:00+00:00',NULL,'UNKNOWN','COMPLETE',"
            "0,0,0,0,0,0,'[]',NULL,'[]')",
            (sid,),
        )
        self.store.db.commit()
        report = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(report.schema_version, 2)
        self.assertIsNone(report.policy)

    def test_migration_adds_policy_columns_without_losing_v2_history(self):
        sid = self.store.scan(
            self.target,
            threading.Event(),
            targets=(self.target,),
            source="before policy migration",
        )
        before = self.store.db.execute(
            "SELECT count(*) FROM results WHERE scan=?", (sid,)
        ).fetchone()[0]
        self.store.db.close()
        db = sqlite3.connect(self.profile / "local.db")
        # This row is an existing v2 record from before policy snapshots.
        db.execute("UPDATE scan_contracts SET schema_version=2 WHERE scan=?", (sid,))
        for column in ("policy_id", "policy_version", "policy_fingerprint", "policy_json"):
            db.execute(f"ALTER TABLE scan_contracts DROP COLUMN {column}")
        db.commit()
        db.close()
        self.store = Store(self.profile)
        self.addCleanup(self.store.db.close)
        old = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(old.schema_version, 2)
        self.assertIsNone(old.policy)
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM results WHERE scan=?", (sid,)).fetchone()[0],
            before,
        )

    def test_policy_migration_rolls_back_all_columns_on_error(self):
        sid = self.store.scan(
            self.target,
            threading.Event(),
            targets=(self.target,),
            source="before failed policy migration",
        )
        self.store.db.execute(
            "UPDATE scan_contracts SET schema_version=2 WHERE scan=?", (sid,)
        )
        self.store.db.commit()
        self.store.db.close()
        legacy = sqlite3.connect(self.profile / "local.db")
        for column in ("policy_id", "policy_version", "policy_fingerprint", "policy_json"):
            legacy.execute(f"ALTER TABLE scan_contracts DROP COLUMN {column}")
        legacy.commit()
        legacy.close()

        original_connect = sqlite3.connect
        connections = []
        alterations = 0

        def connect_with_mid_migration_denial(*args, **kwargs):
            nonlocal alterations
            db = original_connect(*args, **kwargs)

            def authorize(action, arg1, arg2, database, trigger):
                nonlocal alterations
                if action == sqlite3.SQLITE_ALTER_TABLE and "scan_contracts" in (arg1, arg2):
                    alterations += 1
                    if alterations == 2:
                        return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            db.set_authorizer(authorize)
            connections.append(db)
            return db

        try:
            with (
                patch("engine.sqlite3.connect", side_effect=connect_with_mid_migration_denial),
                self.assertRaises(sqlite3.DatabaseError),
            ):
                Store(self.profile)
            self.assertEqual(alterations, 2)
            db = connections[0]
            columns = {row[1] for row in db.execute("PRAGMA table_info(scan_contracts)")}
            self.assertFalse(
                {"policy_id", "policy_version", "policy_fingerprint", "policy_json"}
                & columns
            )
            self.assertEqual(
                db.execute("SELECT schema_version FROM scan_contracts WHERE scan=?", (sid,)).fetchone()[0],
                2,
            )
        finally:
            for db in connections:
                db.close()

        self.store = Store(self.profile)
        self.addCleanup(self.store.db.close)
        old = ScanReport.from_store(self.store.db, sid)
        self.assertEqual(old.schema_version, 2)
        self.assertIsNone(old.policy)

    def test_corrupt_policy_reference_is_rejected(self):
        snapshot = self.capture()
        sid = self.scan_with(snapshot)
        self.store.db.execute(
            "UPDATE scan_contracts SET policy_fingerprint=? WHERE scan=?",
            ("0" * 64, sid),
        )
        self.store.db.commit()
        with self.assertRaisesRegex(ValueError, "incohérente"):
            ScanReport.from_store(self.store.db, sid)


    def test_v3_report_without_policy_is_rejected(self):
        snapshot = self.capture()
        sid = self.scan_with(snapshot)
        self.store.db.execute(
            "UPDATE scan_contracts SET policy_id=NULL, policy_version=NULL, "
            "policy_fingerprint=NULL, policy_json=NULL WHERE scan=?",
            (sid,),
        )
        self.store.db.commit()
        with self.assertRaisesRegex(ValueError, "Politique absente"):
            ScanReport.from_store(self.store.db, sid)


if __name__ == "__main__":
    unittest.main()
