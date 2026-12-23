import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import offline
from app import App, QApplication
from engine import inspect
from protection import Pack


class LocalModels(unittest.TestCase):
    def test_detector(self):
        data = bytearray(512)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 60, 128)
        data[128:134] = b"PE\0\0L\x01"
        struct.pack_into("<HH", data, 148, 224, 0)
        data[152:154] = b"\x0b\x01"
        values = offline.features(data)
        self.assertEqual(len(values), 28)
        offline.check_ember()
        self.assertEqual(len(offline.temporal_features(data)), 23)
        self.assertIsNone(offline.features(data[:155]))
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "test.bin"
            f.write_bytes(data)
            with patch("offline.temporal_alert", return_value=True):
                row = inspect(f, {}, Pack())
                self.assertEqual(row[1], 40)
                self.assertIn("LightGBM", row[2])
                self.assertTrue(f.exists())
        data[132:134] = b"\x64\x86"
        self.assertIsNone(offline.features(data))

    @patch("socket.socket.connect", side_effect=AssertionError("Unwanted online call"))
    def test_private_question(self, remote):
        if not (offline.ROOT / "language.onnx").is_file():
            self.skipTest("Local language model is not installed")
        qt = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as d:
            w = App(Path(d))
            try:
                a = w.assistant
                a.open_mode()
                self.assertEqual(a.mode.count(), 4)
                a.question.setPlainText("Que signifie entropie élevée ?")
                a.local.click()
                deadline = time.monotonic() + 30
                while a.pending and time.monotonic() < deadline:
                    qt.processEvents()
                    time.sleep(0.02)
                self.assertIn("octets", a.answer.toPlainText())
                remote.assert_not_called()
            finally:
                w.close()
                qt.processEvents()

    def test_shortcuts(self):
        self.assertEqual(offline.classify("comment isoler un fichier"), "quarantaine")
        self.assertEqual(offline.classify("sortir de quarantaine"), "restauration")
