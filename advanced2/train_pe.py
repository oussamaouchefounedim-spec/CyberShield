"""Train only on the numerical ClaMP raw CSV, never on executable samples."""

import csv
import hashlib
import json
import os
from collections import defaultdict
from pathlib import Path

import numpy as np
import onnxruntime as ort
from lightgbm import LGBMClassifier
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.model_selection import train_test_split

from offline import FIELDS


def train(path):
    if (
        hashlib.sha256(path.read_bytes()).hexdigest()
        != "3f63b88f9d9563394ece5c28bf90fffeDE46f241dac0d30e0228bb78febaff37".lower()
    ):
        raise ValueError("CSV inattendu")
    rows = defaultdict(set)
    with path.open(newline="") as f:
        for r in csv.DictReader(f):
            if r["Machine"] == "332" and r["Magic"] == "267":
                rows[tuple(float(r[k]) for k in FIELDS)].add(int(r["class"]))
    examples = [(x, next(iter(y))) for x, y in rows.items() if len(y) == 1]
    X = np.asarray([x for x, y in examples], dtype="float32")
    Y = np.asarray([y for x, y in examples])
    x, rest, y, labels = train_test_split(
        X, Y, stratify=Y, test_size=0.30, random_state=42
    )
    vx, tx, vy, ty = train_test_split(
        rest, labels, stratify=labels, test_size=0.5, random_state=42
    )
    model = LGBMClassifier(
        n_estimators=90,
        num_leaves=12,
        max_depth=5,
        min_child_samples=25,
        learning_rate=0.055,
        n_jobs=2,
        random_state=42,
        verbosity=-1,
    )
    model.fit(x, y)
    valid = model.booster_.predict(vx)
    threshold = next(
        (s / 100 for s in range(80, 100) if (valid[vy == 0] >= s / 100).mean() <= 0.01),
        0.995,
    )
    onnx = convert_lightgbm(
        model,
        initial_types=[("features", FloatTensorType([None, len(FIELDS)]))],
        target_opset=15,
        zipmap=False,
    )
    onnx.graph.output[0].type.tensor_type.shape.dim[0].dim_param = "N"
    raw = onnx.SerializeToString()
    out = ort.InferenceSession(raw, providers=["CPUExecutionProvider"]).run(
        None, {"features": tx}
    )
    scores = out[1][:, 1]
    np.testing.assert_allclose(scores, model.booster_.predict(tx), atol=1e-5)
    pred = scores >= threshold
    tp = int(sum(pred & (ty == 1)))
    fp = int(sum(pred & (ty == 0)))
    fn = int(sum(~pred & (ty == 1)))
    tn = int(sum(~pred & (ty == 0)))
    metrics = {
        "train": len(y),
        "validation": len(vy),
        "test": len(ty),
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": tp / max(1, tp + fp),
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / (fp + tn),
    }
    output_root = Path(
        os.environ.get("CYBERSHIELD_TRAINING_OUTPUT_ROOT", "build")
    )
    ROOT = output_root / "candidates" / "clamp"
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT / "pe.onnx").write_bytes(raw)
    (ROOT / "pe_metrics.json").write_text(json.dumps(metrics, indent=2))
    print(metrics)


if __name__ == "__main__":
    data_root = Path(os.environ.get("CYBERSHIELD_TRAINING_DATA_ROOT", "build"))
    train(data_root / "headers.csv")
