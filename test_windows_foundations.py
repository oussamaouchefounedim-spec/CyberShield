"""Cross-platform regression checks for the Windows build scripts."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import windows


class BuildTests(unittest.TestCase):
    def test_hashes_and_direct_dependencies(self):
        def normalize(name: str) -> str:
            return name.lower().replace("_", "-")

        names: set[str] = set()
        for line in (windows.ROOT / "windows.lock").read_text().splitlines():
            self.assertRegex(line, r"^[\w.-]+==[\w.]+ --hash=sha256:[0-9a-f]{64}$")
            name = normalize(line.split("==")[0])
            self.assertNotIn(name, names)
            names.add(name)
        for requirement in (windows.ROOT / "requirements.txt").read_text().splitlines():
            name = normalize(requirement.split("=")[0].rstrip(">"))
            self.assertIn(name, names)

    def test_windows_package_license_inventory_matches_current_runtime(self):
        packaging = (windows.ROOT / "tools/package_windows.py").read_text()
        self.assertNotIn('    "pillow",', packaging)
        self.assertNotIn('    "reportlab",', packaging)

    def test_failed_build_propagates_exit(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(subprocess.CalledProcessError) as raised:
                windows.run("-c", "raise SystemExit(17)", cwd=Path(folder))
            self.assertEqual(raised.exception.returncode, 17)

    def test_existing_output_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            output = root / "dist/CyberShield"
            output.mkdir(parents=True)
            marker = output / "marker"
            marker.write_text("unchanged")
            with (
                patch.object(windows, "ROOT", root),
                self.assertRaisesRegex(RuntimeError, "fresh checkout"),
            ):
                windows.build()
            self.assertEqual(marker.read_text(), "unchanged")
