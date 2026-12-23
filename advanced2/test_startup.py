"""Exercise the actual entry point in a temporary profile."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class StartupTest(unittest.TestCase):
    def test_startup(self):
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, HOME=home, USERPROFILE=home)
            if sys.platform != "win32":
                env["QT_QPA_PLATFORM"] = "offscreen"
            script = """
import runpy
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QWidget
from pathlib import Path
original = QWidget.show
def show(widget):
    original(widget)
    if widget.windowTitle().startswith("CyberShield"):
        assert (Path.home()/".cybershield"/"application.lock").exists()
        print("started", flush=True)
        QTimer.singleShot(100,widget.close)
QWidget.show = show
runpy.run_path("app.py", run_name="__main__")
"""
            proc = subprocess.run(
                [sys.executable, "-c", script], check=False, env=env, capture_output=True, timeout=30
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(b"started", proc.stdout)
            self.assertTrue((Path(home) / ".cybershield" / "local.db").exists())
