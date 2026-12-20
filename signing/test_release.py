import tempfile
import unittest
from pathlib import Path

from download import render, validate
from release import MSI, compare, inventory, sha, write


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.app = self.root / "CyberShield.exe"
        self.app.write_bytes(b"MZ")
        bridge = self.root / "_internal/bridge/CyberShieldLink.exe"
        bridge.parent.mkdir(parents=True)
        bridge.write_bytes(b"MZ")
        self.row = {
            "file": self.app.name,
            "sha256": sha(self.app),
            "verified": True,
            "timestamp": "time",
            "tsa": "authority",
        }

    def test_inventory(self):
        self.assertEqual(len(inventory(self.root)), 2)
        self.app.unlink()
        self.assertRaises(ValueError, inventory, self.root)

    def test_private(self):
        for name in ("secret.PFX", ".env.local", "unapproved.pem", "hidden.txt"):
            with self.subTest(name=name):
                f = self.root / name
                f.write_bytes(b"MZ" if name.endswith(".txt") else b"data")
                self.assertRaises(ValueError, inventory, self.root)
                f.unlink()

    def test_tamper(self):
        self.app.write_bytes(b"MZ changed")
        self.assertRaises(
            ValueError, compare, [self.row], {self.app.name: sha(self.app)}
        )

    def test_timestamp(self):
        for field in ("tsa", "timestamp", "verified"):
            self.assertRaises(
                ValueError,
                compare,
                [dict(self.row, **{field: False})],
                {self.app.name: sha(self.app)},
            )

    def test_duplicate(self):
        self.assertRaises(
            ValueError, compare, [self.row, self.row], inventory(self.root)
        )

    def test_preview(self):
        self.assertIn("button disabled", render())
        self.assertNotIn("/releases/download/", render())

    def test_gate(self):
        m = self.root / MSI
        m.write_bytes(b"fixture")
        digest = sha(m)
        policy = {
            "subject": "<test>",
            "version": "1.0.0",
            "date": "2026-01-01",
            "approvedCommit": "test",
            "approvedMSI": digest,
        }
        write(
            self.root / "evidence.json",
            {
                "version": "1.0.0",
                "commit": "test",
                "publisher": "<test>",
                "size": 7,
                "sha256": digest,
                "installer": dict(self.row, file=MSI, sha256=digest),
            },
        )
        policy["approvedVM"] = ""
        with self.assertRaises(FileNotFoundError):
            validate(self.root, policy)
        vm = self.root / "vm.json"
        record = {
            "sha256": digest,
            "install": True,
            "upgrade": False,
            "launch": True,
            "models": True,
            "logs": True,
            "quarantine": True,
            "uninstall": True,
        }
        write(vm, record)
        policy["approvedVM"] = sha(vm)
        self.assertRaises(ValueError, validate, self.root, policy)
        vm.unlink()
        write(vm, dict(record, upgrade=True))
        policy["approvedVM"] = sha(vm)
        self.assertIn("&lt;test&gt;", render(validate(self.root, policy)))
        self.assertRaises(ValueError, validate, self.root, dict(policy, approvedMSI=""))
        m.write_bytes(b"changed")
        self.assertRaises(ValueError, validate, self.root, policy)
