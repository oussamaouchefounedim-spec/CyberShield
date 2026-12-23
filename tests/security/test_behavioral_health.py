"""Synthetic watcher queue and degraded-health tests; no destructive actions."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import protection
from security_core import State, health


def event(path: Path, kind="modified"):
    return Mock(
        event_type=kind,
        is_directory=False,
        src_path=str(path),
        dest_path=str(path),
    )


class BehavioralHealthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cybershield-watch-test-")
        self.root = Path(self.temp.name)
        self.base = self.root / "private"
        self.base.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def make_watch(self):
        observer = Mock()
        observer.is_alive.return_value = True
        with patch("protection.Observer", return_value=observer):
            watch = protection.Watch(self.root, self.base)
        return watch, observer

    def test_queue_overflow_is_recorded_and_health_stays_degraded(self):
        watch, observer = self.make_watch()
        self.addCleanup(watch.close)
        with patch.object(protection.Watch, "MAX_PENDING", 1), patch(
            "protection.time.monotonic", return_value=10.0
        ):
            watch.on_any_event(event(self.root / "a.txt"))
            watch.on_any_event(event(self.root / "b.txt"))
            self.assertEqual(watch.health, "DEGRADED")
            self.assertEqual(watch.total_dropped, 1)
            self.assertIn("saturée", watch.degraded_reason)
            self.assertEqual(watch.drain(False), ([], (False, True)))
        self.assertEqual(watch.health, "DEGRADED")
        self.assertEqual(watch.last_dropped, 1)
        self.assertTrue(observer.is_alive())

    def test_duplicate_path_updates_are_coalesced_not_lost(self):
        watch, _ = self.make_watch()
        self.addCleanup(watch.close)
        with patch("protection.time.monotonic", side_effect=(10.0, 10.2, 12.0)):
            path = self.root / "document.txt"
            watch.on_any_event(event(path))
            watch.on_any_event(event(path))
            ready, _ = watch.drain()
        self.assertEqual(ready, [path])
        self.assertEqual(watch.received, 2)
        self.assertEqual(watch.coalesced, 1)
        self.assertEqual(watch.health, "ON")
        self.assertEqual(watch.metrics()["paths_processed"], 1)
        self.assertEqual(watch.metrics()["latency_p95_ms"], 1800)

    def test_dead_observer_and_degraded_observer_have_distinct_health(self):
        watch, observer = self.make_watch()
        self.addCleanup(watch.close)
        worker = Mock()
        worker.is_alive.return_value = True
        self.assertEqual(health(worker, degraded=True), State.DEGRADED)
        observer.is_alive.return_value = False
        self.assertEqual(watch.health, "ERROR")
        self.assertEqual(health(observer), State.ERROR)


if __name__ == "__main__":
    unittest.main()
