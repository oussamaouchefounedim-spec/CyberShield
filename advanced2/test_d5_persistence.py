"""Crash probes use only child processes and temporary SQLite databases."""

import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import IncidentWriter, Store


def crash(root, stage):
    real = sqlite3.connect

    def connect(path, *args, **kwargs):
        c = real(path, *args, **kwargs)
        name = Path(path).name

        def trace(sql):
            if stage == "precommit" and name == "incident_queue.db" and sql == "COMMIT":
                os._exit(79)
            if (name, sql.split(" VALUES")[0]) == (
                "incident_queue.db",
                "INSERT INTO pending",
            ) and stage == "before":
                os._exit(79)
            if stage == "transfer" and sql.startswith("INSERT INTO incident_ids"):
                os._exit(79)
            if stage == "ack" and sql.startswith("DELETE FROM pending"):
                os._exit(79)

        c.set_trace_callback(trace)
        return c

    with patch("sqlite3.connect", connect):
        if stage == "accepted":
            threading.setprofile(
                lambda frame, event, arg: (
                    threading.Event().wait(15)
                    if event == "call" and frame.f_code is IncidentWriter._run.__code__
                    else None
                )
            )
        w = IncidentWriter(root)
        if not w.submit("Surveillance · test"):
            raise RuntimeError("unexpected rejection")
        if stage == "accepted":
            os._exit(79)
        time.sleep(8)
        raise RuntimeError(stage)


class Persistence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = Store(self.root).db
        self.addCleanup(self.db.close)

    def wait(self, w):
        end = time.monotonic() + 15
        while w.snapshot() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(len(w.snapshot()), 0)

    def total(self):
        return self.db.execute(
            "SELECT count(*),count(distinct action) FROM audit"
        ).fetchone()

    def check_crash(self, stage):
        code = subprocess.run(
            [sys.executable, "-B", __file__, str(self.root), stage],
            timeout=20,
            check=False,
        ).returncode
        self.assertEqual(code, 79)
        for _ in range(2):
            w = IncidentWriter(self.root)
            try:
                self.wait(w)
            finally:
                self.assertTrue(w.close())
            self.assertEqual(
                self.total(), (0, 0) if stage in ("before", "precommit") else (1, 1)
            )

    def test_rollback_before_commit(self):
        self.check_crash("precommit")

    def test_both_logs_locked(self):
        w = IncidentWriter(self.root)
        self.addCleanup(w.close)
        for db in ("incident_queue.db", "incident_refusals.db"):
            conn = sqlite3.connect(self.root / db)
            self.addCleanup(conn.close)
            conn.execute("BEGIN IMMEDIATE")
        self.assertFalse(w.submit("locked"))
        self.assertEqual((w.refused, w.unrecorded), (1, 1))
        self.assertIn("trace non enregistrée", w.last_refusal)
        self.assertEqual(self.total(), (0, 0))

    def test_before_queue_insert(self):
        self.check_crash("before")

    def test_after_accept_before_worker(self):
        self.check_crash("accepted")

    def test_main_transaction(self):
        self.check_crash("transfer")

    def test_postcommit_pre_ack(self):
        self.check_crash("ack")

    def test_queue_lock(self):
        w = IncidentWriter(self.root)
        self.addCleanup(w.close)
        other = sqlite3.connect(self.root / "incident_queue.db")
        try:
            other.execute("BEGIN IMMEDIATE")
            self.assertFalse(w.submit("rejected"))
            self.assertIn("indisponible", w.last_refusal)
        finally:
            other.close()
        self.assertTrue(w.submit("accepted"))
        self.wait(w)
        self.assertEqual(self.total(), (1, 1))
        self.assertEqual(w.refused, 1)
        self.assertEqual(w.unrecorded, 0)

    def test_saturation(self):
        w = IncidentWriter(self.root)
        self.addCleanup(w.close)
        self.db.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        accepted = sum(w.submit(str(i)) for i in range(5000))
        print(
            "D5 burst",
            accepted,
            w.refused,
            "seconds",
            round(time.monotonic() - start, 3),
            flush=True,
        )
        self.assertEqual((accepted, w.refused, w.unrecorded), (1024, 3976, 0))
        self.assertTrue(w.close())
        self.db.rollback()
        log = sqlite3.connect(self.root / "incident_refusals.db")
        try:
            self.assertEqual(
                log.execute(
                    "SELECT SUM(total) FROM refusals WHERE reason='file saturée'"
                ).fetchone(),
                (3976,),
            )
        finally:
            log.close()
        w = IncidentWriter(self.root)
        self.addCleanup(w.close)
        self.wait(w)
        self.assertEqual(self.total(), (1024, 1024))
        for start in range(5000, 10000, 500):
            self.assertTrue(all(w.submit(str(i)) for i in range(start, start + 500)))
            self.wait(w)
        self.assertEqual(self.total(), (6024, 6024))


if __name__ == "__main__":
    crash(Path(sys.argv[1]), sys.argv[2])
