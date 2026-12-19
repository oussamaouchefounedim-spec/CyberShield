import unittest
import tempfile
import threading
import time
from unittest.mock import patch
from cryptography.fernet import InvalidToken
from engine import Store, Path, TEST, inspect


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.s = Store(self.root/"db")
        self.addCleanup(self.s.db.close)
        self.file = self.root/"example.txt"
        self.data = b"CyberShield harmless test"
        self.file.write_bytes(self.data)

    def test_scan(self):
        self.s.scan(self.root, threading.Event())
        self.assertEqual(sorted(self.s.db.execute("SELECT score FROM results")), [(-1,), (100,)])

    def test_cancel(self):
        stop = threading.Event()
        stop.set()
        self.s.scan(self.root, stop)
        self.assertEqual(self.s.db.execute("SELECT state FROM scans").fetchone()[0],"Annulée")

    def test_rules(self):
        p = self.root/"doc.pdf.exe"
        p.touch()
        self.assertEqual(inspect(p,{})[1],60)
        self.assertEqual(inspect(self.file,{})[1],0)

    def test_changed(self):
        self.file.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.s.isolate(self.file,TEST,"test")
        self.assertTrue(self.file.exists())

    def isolate(self):
        self.s.isolate(self.file,TEST,"test")
        self.assertFalse(self.file.exists())
        return self.s.db.execute("SELECT id FROM vault").fetchone()[0]

    def test_restore(self):
        uid = self.isolate()
        self.file.touch()
        with self.assertRaises(FileExistsError):
            self.s.release(uid,True)
        self.file.unlink()
        self.s.release(uid,True)
        self.assertEqual(self.file.read_bytes(), self.data)

    def test_integrity(self):
        uid = self.isolate()
        self.s.db.execute("UPDATE vault SET payload=?", (b"tampered",))
        with self.assertRaises(InvalidToken):
            self.s.release(uid, True)
        self.s.release(uid,False)
        self.assertFalse(self.file.exists())

    def test_interface(self):
        from app import App, tk
        win = tk.Tk()
        win.withdraw()
        a = App(win,self.root/"gui")
        self.addCleanup(a.close)
        a.start(self.file)
        deadline = time.monotonic()+10
        while a.busy and time.monotonic()<deadline:
            win.update()
            time.sleep(.01)
        self.assertIn("1 alertes",a.summary)
        for ext in ["pdf","json"]:
            dest = self.root/("report."+ext)
            with patch("app.fd.asksaveasfilename",return_value=str(dest)):
                a.export(ext)
            self.assertGreater(dest.stat().st_size,100)
            self.assertNotIn(str(self.root).encode(),dest.read_bytes())

