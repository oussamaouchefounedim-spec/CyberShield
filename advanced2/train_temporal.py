"""Evaluate strictly later observations, deduplicating by the numerical input."""

import argparse
import json
import os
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
from train_large import metrics, predict

from offline import temporal_threshold, verified
from training_lab import LAB, MANIFEST, assess, digest, prepare, review, thresholds


def dataset():
    data_root = Path(os.environ.get("CYBERSHIELD_TRAINING_DATA_ROOT", "build"))
    return prepare(data_root / "ember", json.loads(MANIFEST.read_bytes()))


def train(*, pe32=False):
    start = time.perf_counter()
    LAB.mkdir(parents=True, exist_ok=True)
    prefix = "pe32-" if pe32 else "trees-"
    folder = Path(tempfile.mkdtemp(prefix=prefix, dir=LAB))
    total, parts = dataset()
    if pe32:
        parts = [(a[a[:, 0] == 267], b[a[:, 0] == 267]) for a, b in parts]
    if any(set(labels.tolist()) != {0, 1} for _, labels in parts):
        raise ValueError("Both classes required in each partition")
    (x, y), (vx, vy), (tx, ty) = parts
    for part, (features, labels) in zip(
        ("train", "validation", "test"), parts, strict=True
    ):
        np.savez_compressed(folder / (part + ".npz"), x=features, y=labels)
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
    graph_name = "cybershield_pe23_x86_v1" if pe32 else "cybershield_pe23_v1"
    model = convert_lightgbm(
        clf,
        name=graph_name,
        initial_types=[("features", FloatTensorType([None, 23]))],
        target_opset=15,
        zipmap=False,
    )
    model.graph.output[0].type.tensor_type.shape.dim[0].dim_param = "N"
    model.graph.name = graph_name
    model.opset_import.sort(key=lambda op: (op.domain, op.version))
    raw = model.SerializeToString(deterministic=True)
    checkpoint_sha256 = digest(clf.booster_.model_to_string().encode("utf-8"))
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
        if not mask.any():
            continue
        results[name] = metrics(ty[mask], scores[mask], threshold)
    results["test_count"] = results.pop("test")
    deployed = verified("temporal.onnx")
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
        version="pe23-x86-v1" if pe32 else "pe23-trees-v1",
        dataset_version=json.loads(MANIFEST.read_bytes())["version"],
        training_code=digest(Path(__file__).read_bytes()),
        preparation_code=digest(Path("training_lab.py").read_bytes()),
        checkpoint=checkpoint_sha256,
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
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--pe32", action="store_true", help="Evaluate only PE32 rows from EMBER"
    )
    train(pe32=parser.parse_args().pe32)
