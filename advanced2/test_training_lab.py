import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import onnxruntime as ort

from training_lab import assess, digest, export, prepare, review


class TrainingLabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        rows = {
            "early_train.json": [
                [1, 0, *range(1, 24)],
                [2, 1, *range(24, 47)],
                [45, 0, *range(47, 70)],
                [51, 1, *range(70, 93)],
            ],
            "future_test.json": [
                [52, 0, *range(93, 116)],
                [63, 1, *range(116, 139)],
            ],
        }
        for name, records in rows.items():
            (self.root / name).write_text(json.dumps(records))
        self.file = self.root / "early_train.json"

    def manifest(self):
        return {
            "sha256": {p.name: digest(p.read_bytes()) for p in self.root.glob("*.json")}
        }

    def test_duplicates(self):
        rows = json.loads(self.file.read_bytes())
        self.file.write_text(json.dumps(rows * 2))
        _, parts = prepare(self.root, self.manifest())
        self.assertEqual([len(x) for x, _ in parts], [2, 2, 2])
        self.assertEqual(len({r.tobytes() for x, _ in parts for r in x}), 6)

    def test_cross_period(self):
        test = self.root / "future_test.json"
        later = json.loads(test.read_bytes())
        duplicate = json.loads(self.file.read_bytes())[0]
        duplicate[0] = later[0][0]
        test.write_text(json.dumps([*later, duplicate]))
        _, parts = prepare(self.root, self.manifest())
        self.assertEqual([len(x) for x, _ in parts], [2, 2, 2])

    def test_bad_data(self):
        with self.assertRaises(ValueError):
            prepare(self.root, {"sha256": {}})
        rows = json.loads(self.file.read_bytes())
        good = self.manifest()
        for bad in (
            "[]",
            "{",
            json.dumps(rows[:1]),
            json.dumps([[0, 99, *rows[0][2:]], rows[1]]),
        ):
            self.file.write_text(bad)
            with self.assertRaises(ValueError):
                prepare(self.root, self.manifest())
            with self.assertRaises(ValueError):
                prepare(self.root, good)

    def test_refusal(self):
        y = np.array([0, 1])
        bad = assess(y, np.array([0.8, 0.2]), 0.5)
        with self.assertRaises(ValueError):
            review({"test": bad, "parity": 0})
        good = assess(y, np.array([0.2, 0.8]), 0.5)
        with self.assertRaises(ValueError):
            review({"test": good, "parity": float("nan")})
        self.assertEqual(review({"test": good, "parity": 0}), "review-only")

    def test_export(self):
        w = np.arange(23, dtype=np.float32) / 100
        x = np.stack([np.full(23, n, np.float32) for n in (-8, 0, 8)])
        session = ort.InferenceSession(
            export(w, 0.25), providers=["CPUExecutionProvider"]
        )
        output = session.run(None, {"normalized": x})[0].ravel()
        np.testing.assert_allclose(output, 1 / (1 + np.exp(-(x @ w + 0.25))), atol=2e-5)
