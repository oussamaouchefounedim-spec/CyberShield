"""Evaluate strictly later observations, deduplicating by the numerical input."""

import json
import platform
import tempfile
import time
from pathlib import Path

import lightgbm
import numpy as np
import onnxmltools
import onnxruntime
import psutil
from lightgbm import LGBMClassifier
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType

from offline import temporal_threshold, verified
from train_large import metrics, predict
from training_lab import LAB, MANIFEST, assess, digest, prepare, review, thresholds


def dataset():
    return prepare(Path("build/ember"), json.loads(MANIFEST.read_bytes()))


def train():
    start = time.perf_counter()
    LAB.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="trees-", dir=LAB))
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
        name="cybershield_pe23_v1",
        initial_types=[("features", FloatTensorType([None, 23]))],
        target_opset=15,
        zipmap=False,
    )
    model.graph.output[0].type.tensor_type.shape.dim[0].dim_param = "N"
    model.graph.name = "cybershield_pe23_v1"
    model.opset_import.sort(key=lambda op: (op.domain, op.version))
    raw = model.SerializeToString(deterministic=True)
    clf.booster_.save_model(str(folder / "checkpoint.txt"))
    tick = time.perf_counter()
    scores = predict(raw, tx)
    latency = (time.perf_counter() - tick) * 1000
    expected = clf.booster_.predict(tx)
    np.testing.assert_allclose(scores, expected, atol=2e-5, rtol=0)
    np.testing.assert_array_equal(scores >= threshold, expected >= threshold)
    edges = np.array([[0] * 23, [4294967295] * 23], dtype="float32")
    np.testing.assert_allclose(
        predict(raw, edges), clf.booster_.predict(edges), atol=2e-5, rtol=0
    )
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
    results["test_count"] = results.pop("test")
    deployed = verified("temporal.onnx").read_bytes()
    reference = predict(deployed, tx)
    results.update(
        deployed={
            "sha256": digest(deployed),
            "metrics": assess(ty, reference, temporal_threshold()),
            "differences": int(
                np.sum((reference >= temporal_threshold()) != (scores >= threshold))
            ),
        },
        validation_grid=thresholds(vy, clf.booster_.predict(vx)),
        validation_metrics=assess(vy, clf.booster_.predict(vx), threshold),
        test=assess(ty, scores, threshold),
        parity=float(np.max(abs(scores - expected))),
        manifest=digest(MANIFEST.read_bytes()),
        version="pe23-trees-v1",
        onnx=digest(raw),
        params=clf.get_params(),
        python=platform.python_version(),
        numpy=np.__version__,
        ort=onnxruntime.__version__,
        lightgbm=lightgbm.__version__,
        onnxmltools=onnxmltools.__version__,
        elapsed_s=time.perf_counter() - start,
        batch_ms=latency,
        rss_end=psutil.Process().memory_info().rss,
        ram=psutil.virtual_memory().total,
        cpu=platform.machine(),
        cores=psutil.cpu_count(),
    )
    try:
        results["decision"] = review(results)
    except ValueError:
        results["decision"] = "rejected"
    (folder / "candidate.onnx").write_bytes(raw)
    (folder / "report.json").write_text(json.dumps(results, indent=2))
    print(folder, results["decision"], results["test"])
    return results


if __name__ == "__main__":
    train()
