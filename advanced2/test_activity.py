import queue
import socket
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import psutil

import activity
from engine import Store


class ActivityTests(unittest.TestCase):
    def test_file_events_never_follow_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            db = Store(root / "data")
            try:
                replaced = root / "setup.exe"
                replaced.mkdir()
                (replaced / "nested").write_bytes(b"CyberShield harmless test")
                sid = db.scan(
                    replaced, activity.threading.Event(), source="Installation"
                )
                self.assertEqual(
                    db.db.execute(
                        "SELECT score FROM results WHERE scan=?", (sid,)
                    ).fetchall(),
                    [(-1,)],
                )
            finally:
                db.db.close()

    def test_notifications(self):
        from app import App, QApplication

        qt = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            window = App(Path(tmp).resolve())
            try:
                window.show_page(10)
                rows = [(100, "demo.exe", "Test CyberShield")]
                with (
                    patch("app.QSystemTrayIcon.supportsMessages", return_value=True),
                    patch.object(window.tray, "isVisible", return_value=True),
                    patch.object(window.tray, "showMessage") as message,
                ):
                    window.security_events.put(("batch", (1, rows)))
                    window.poll_security()
                    self.assertEqual(window.detected, 1)
                    self.assertIn("demo.exe", message.call_args.args[1])
                    window.toggle_notifications()
                    window.notify_result(rows, "Installation")
                    message.assert_called_once()
            finally:
                window.close()
                qt.processEvents()

    @unittest.skipUnless(activity.os.name == "nt", "Windows Installer")
    def test_installer_argument(self):
        p = SimpleNamespace(
            info={"exe": r"C:\Windows\System32\msiexec.exe"},
            cmdline=lambda: ["msiexec", "/i", r"C:\Apps\Setup demo.msi", "/quiet"],
        )
        self.assertEqual(activity.installer_target(p), r"C:\Apps\Setup demo.msi")
        p.cmdline = lambda: ["msiexec", "/i", r"\\server\share\demo.msi"]
        self.assertIsNone(activity.installer_target(p))

    def test_sockets(self):
        sample = SimpleNamespace(
            pid=None,
            type=socket.SOCK_STREAM,
            laddr=("::", 443),
            raddr=(),
            status="LISTEN",
        )
        udp = SimpleNamespace(
            pid=None,
            type=socket.SOCK_DGRAM,
            laddr=("127.0.0.1", 123),
            raddr=("10.0.0.1", 53),
            status="NONE",
        )
        with (
            patch.object(psutil, "net_connections", return_value=[sample, udp]),
            patch("socket.getaddrinfo", side_effect=AssertionError),
        ):
            rows = activity.sockets()
            self.assertIn("Toutes interfaces", [r[-1] for r in rows])
            self.assertIn("[::]:443", [r[4] for r in rows])
            self.assertEqual({r[3] for r in rows}, {"TCP", "UDP"})

    def test_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            base = folder / "data"
            db = Store(base)
            events = queue.Queue()
            with (
                patch.object(activity, "app_dirs", return_value=[]),
                patch.object(activity.tempfile, "gettempdir", return_value=str(folder)),
                patch.object(activity.psutil, "process_iter", return_value=[]),
            ):
                watch = activity.InstallationMonitor(base, folder, events)
                watch.start()
                try:
                    deadline = time.monotonic() + 14
                    while time.monotonic() < deadline:
                        kind, value = events.get(timeout=8)
                        self.assertNotEqual(kind, "warning", value)
                        if kind == "ready":
                            self.assertEqual(value, 1)
                            (folder / "demo.exe").write_bytes(
                                b"CyberShield harmless test"
                            )
                        if kind == "batch":
                            self.assertEqual(value[1][0][0], 100)
                            self.assertEqual(
                                db.db.execute("SELECT source FROM metadata").fetchone()[
                                    0
                                ],
                                "Installation",
                            )
                            break
                    else:
                        self.fail("Missing alert")
                finally:
                    watch.stop_event.set()
                    watch.join(5)
                    db.db.close()
                self.assertFalse(watch.is_alive())

    def test_new_process_and_exclusions(self):
        folder = Path.cwd()
        watch = activity.InstallationMonitor(folder / "data", folder, queue.Queue())

        def process(pid):
            return SimpleNamespace(
                pid=pid, info={"exe": str(folder / f"app{pid}.exe"), "create_time": 1}
            )

        with patch.object(
            psutil, "process_iter", side_effect=[[process(1)], [process(1), process(2)]]
        ):
            watch.processes()
            watch.processes()
        watch.enqueue(folder / "data" / "secret.exe")
        watch.enqueue(folder / "notes.txt")
        watch.enqueue("//server/share/file.exe")
        self.assertEqual(list(watch.pending), [folder / "app2.exe"])
