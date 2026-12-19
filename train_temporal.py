"""Evaluate strictly later observations, deduplicating by the numerical input."""

import json, hashlib
from pathlib import Path
import numpy as np
from lightgbm import LGBMClassifier
from train_large import metrics, predict
from offline import ROOT
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType


def dataset():
    paths = sorted(Path("build/ember").glob("*.json"))
    assert len(paths) == 64
    seen = {}
    partitions = [[], [], []]
    count = 0
    for p in paths:
        for week, label, *x in json.loads(p.read_text()):
            count += 1
            key = np.array(x, dtype="<f4").tobytes()
            part = 0 if week < 44 else 1 if week < 52 else 2
            assert (part == 2) == ("test" in p.name)
            if key not in seen:
                seen[key] = (part, set())
            if seen[key][0] == part:
                seen[key][1].add(label)
    for k, (i, labels) in seen.items():
        if len(labels) == 1:
            partitions[i].append((np.frombuffer(k, dtype="<f4"), next(iter(labels))))
    return count, [
        (np.stack([a for a, b in rows]), np.array([b for a, b in rows]))
        for rows in partitions
    ]


def train():
    total, ((x, y), (vx, vy), (tx, ty)) = dataset()
    best = None
    for leaves in (16, 32, 48):
        clf = LGBMClassifier(
            n_estimators=190,
            num_leaves=leaves,
            max_depth=8,
            learning_rate=0.06,
            class_weight="balanced",
            random_state=42,
            n_jobs=2,
            verbosity=-1,
            min_child_samples=25,
        )
        clf.fit(x, y)
        valid = clf.booster_.predict(vx)
        threshold = float(np.quantile(valid[vy == 0], 0.99, method="higher")) + 1e-5
        result = metrics(vy, valid, threshold)
        if best is None or result["recall"] > best[0]:
            best = (result["recall"], clf, threshold)
    _, clf, threshold = best
    model = convert_lightgbm(
        clf,
        initial_types=[("features", FloatTensorType([None, 23]))],
        target_opset=15,
        zipmap=False,
    )
    model.graph.output[0].type.tensor_type.shape.dim[0].dim_param = "N"
    raw = model.SerializeToString()
    scores = predict(raw, tx)
    np.testing.assert_allclose(scores, clf.booster_.predict(tx), atol=2e-5)
    results = dict(
        total=total,
        train=len(y),
        positive_train=int(y.sum()),
        validation=len(vy),
        test=len(ty),
        threshold=threshold,
        **metrics(ty, scores, threshold),
    )
    for magic, name in [(267, "PE32"), (523, "PE64")]:
        mask = tx[:, 0] == magic
        results[name] = metrics(ty[mask], scores[mask], threshold)
    (ROOT / "temporal.onnx").write_bytes(raw)
    (ROOT / "temporal_metrics.json").write_text(json.dumps(results, indent=2))
    manifest = json.loads((ROOT / "checksums.json").read_text())
    for name in ("temporal.onnx", "temporal_metrics.json", "domain_metrics.json"):
        manifest[name] = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
    (ROOT / "checksums.json").write_text(json.dumps(manifest, indent=2))
    print(results)


if __name__ == "__main__":
    train()
