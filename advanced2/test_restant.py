import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import test_final_local as previous
from vault_review import digest, review_offline

from app import activate_incident


class Images(unittest.TestCase):
    setUp = previous.Vault.setUp

    def snapshot(self):
        self.store.db.close()
        return self.db.read_bytes()

    def verify(self, image, reason, expected=None):
        copy = self.db.with_name("synthetic-copy.db")
        copy.write_bytes(image)
        original = digest(self.db.read_bytes())
        report = review_offline(copy, self.store.cipher, expected_sha256=expected)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["reason"], reason)
        self.assertTrue(copy.read_bytes() == image)
        self.assertEqual(original, digest(self.db.read_bytes()))

    def test_corrupt(self):
        image = bytearray(self.snapshot())
        image[100] = 0xff
        self.verify(image, "sqlite")

    def test_truncated(self):
        self.verify(self.snapshot()[:-512], "incomplete_image")

    def test_manifest(self):
        image = self.snapshot()
        self.verify(image, "hash_mismatch", "0" * 64)
        result = review_offline(self.db, self.store.cipher, expected_sha256=digest(image))
        self.assertEqual(result["status"], "PASS")

    def test_wrong_item_hash(self):
        self.store.db.execute("UPDATE vault SET sha=?", ("0"*64,))
        self.store.db.commit()
        self.snapshot()
        self.assertEqual(review_offline(self.db, self.store.cipher)["invalid"], 1)

    def test_multiple_links(self):
        self.snapshot()
        os.link(self.db, self.db.with_name("alias"))
        self.assertEqual(review_offline(self.db, self.store.cipher)["status"], "BLOCKED")


class Activation(unittest.TestCase):
    def test_reject(self):
        window = Mock()
        for args in ([], ["--incident"], ["--incident", "../db"], ["--incident", "a"*32, "x"]):
            self.assertFalse(activate_incident(window, args))
        window.open_notification.assert_not_called()

    def test_new_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, USERPROFILE=tmp, HOME=tmp, APPDATA=tmp,
                       LOCALAPPDATA=tmp, QT_QPA_PLATFORM="offscreen")
            code = """
from pathlib import Path
import sys
from app import QApplication, App, activate_incident
qt = QApplication([])
g = App(Path.home() / '.cybershield')
g.timer.stop()
g.monitor.stop()
a,b = 'a'*32,'b'*32
if sys.argv[1] == 'seed':
    with g.db:
        for uid in (a,b):
            row = g.db.execute("INSERT INTO audit(action,sha) VALUES('Surveillance · test','')").lastrowid
            g.db.execute("INSERT INTO incident_ids VALUES(?,?)",(uid,row))
else:
    for uid in (a,b,b,a,'c'*32):
        assert activate_incident(g,['--incident',uid])
        qt.processEvents()
        assert g.page == 11
        if uid in (a,b):
            assert g.selected() == uid
        else:
            assert not g.table_view.selectedItems() and 'introuvable' in g.status.text()
g.close()
"""
            for phase in ("seed", "restart"):
                subprocess.run([sys.executable, "-B", "-c", code, phase], env=env,
                               cwd=Path(__file__).parent, check=True, timeout=40)
