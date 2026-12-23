import base64
import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path

from protection import Pack


class TrainingTests(unittest.TestCase):
    @unittest.skipUnless(
        importlib.util.find_spec("onnx"), "Installer onnx pour tester l'entraînement"
    )
    def test_numeric_pipeline(self):
        from train import train

        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / "synthetic.csv"
            model = Path(d) / "synthetic.onnx"
            with data.open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(
                    ["id", "split", "size", "entropy", "mz", "suffixes", "label"]
                )
                for split in ("train", "validation", "test"):
                    for i in range(10):
                        writer.writerow(
                            [
                                split + str(i),
                                split,
                                100 + i,
                                1 + 6 * (i % 2),
                                i % 2,
                                1,
                                i % 2,
                            ]
                        )
            self.assertEqual(train(data, model)["samples"], 10)
            pack = Pack({"model": base64.b64encode(model.read_bytes()).decode()})
            self.assertGreater(
                pack.predict([102, 7, 1, 1]), pack.predict([102, 1, 0, 1])
            )
