"""Reproducible CPU reference for authorized numeric EMBER features only."""

import hashlib
import json
import os
import platform
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import psutil
from onnx import TensorProto, helper, numpy_helper

MANIFEST = Path(os.environ.get("CYBERSHIELD_TRAINING_MANIFEST", "training/ember.json"))
LAB = Path(os.environ.get("CYBERSHIELD_TRAINING_LAB", "build/experiments"))
SEED = 42


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare(source, manifest):
    paths = manifest["sha256"]
    if not paths or {p.name for p in source.glob("*.json")} != set(paths):
        raise ValueError("Jeu vide ou incomplet")
    seen = {}
    count = 0
    for name, expected in sorted(paths.items()):
        raw = (source / name).read_bytes()
        if digest(raw) != expected:
            raise ValueError("Empreinte invalide")
        rows = json.loads(raw)
        if not isinstance(rows, list) or not rows:
            raise ValueError("Fragment invalide")
        for r in rows:
            if (
                not isinstance(r, list)
                or len(r) != 25
                or any(type(i) is not int or not 0 <= i <= 4294967295 for i in r)
            ):
                raise ValueError("Schéma PE23 invalide")
            week, label, *values = r
            if (
                label not in (0, 1)
                or week > 63
                or (week >= 52) != name.endswith("_test.json")
            ):
                raise ValueError("Classe ou période inconnue")
            part = 0 if week < 44 else 1 if week < 52 else 2
            key = np.asarray(values, dtype="<f4").tobytes()
            count += 1
            if key not in seen or part < seen[key][0]:
                seen[key] = (part, {label})
            elif part == seen[key][0]:
                seen[key][1].add(label)
    sets = []
    for i in range(3):
        data = [
            (np.frombuffer(k, dtype="<f4"), next(iter(labels)))
            for k, (part, labels) in sorted(seen.items())
            if part == i and len(labels) == 1
        ]
        if not data:
            raise ValueError("Partition vide")
        x = np.stack([a for a, _ in data])
        y = np.array([b for _, b in data])
        if min(y.mean(), 1 - y.mean()) < 0.001:
            raise ValueError("Classe absente ou déséquilibre extrême")
        sets.append((x, y))
    return count, sets


def assess(y, scores, threshold):
    pred = scores >= threshold
    tp = int(y[pred].sum())
    fp = int(pred.sum()) - tp
    fn = int(y.sum()) - tp
    tn = len(y) - tp - fp - fn
    order = np.argsort(-scores, kind="stable")
    ends = np.r_[np.flatnonzero(np.diff(scores[order])), len(scores) - 1]
    hits = np.cumsum(y[order])[ends]
    ap = float((np.diff(np.r_[0, hits]) * hits / (ends + 1)).sum() / y.sum())
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": tp / max(1, tp + fp),
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "pr_auc_step": ap,
        "fpr": fp / (fp + tn),
    }


def export(weights, bias):
    graph = helper.make_graph(
        [
            helper.make_node("Gemm", ["normalized", "W", "B"], ["logits"]),
            helper.make_node("Sigmoid", ["logits"], ["score"]),
        ],
        "PE23-logistic-v1",
        [helper.make_tensor_value_info("normalized", TensorProto.FLOAT, [None, 23])],
        [helper.make_tensor_value_info("score", TensorProto.FLOAT, [None, 1])],
        [
            numpy_helper.from_array(weights.reshape(-1, 1).astype("float32"), "W"),
            numpy_helper.from_array(np.array([bias], "float32"), "B"),
        ],
    )
    model = helper.make_model(
        graph, opset_imports=[helper.make_opsetid("", 15)], ir_version=8
    )
    onnx.checker.check_model(model)
    return model.SerializeToString()


def thresholds(y, valid):
    results = []
    for q in (0.95, 0.98, 0.99, 0.995):
        threshold = float(np.quantile(valid[y == 0], q, method="higher")) + 1e-5
        results.append(
            {"quantile": q, "threshold": threshold, **assess(y, valid, threshold)}
        )
    return results


def review(report):
    m = report["test"]
    if not (
        report["parity"] <= 2e-5
        and m["recall"] >= 0.5
        and m["fpr"] <= 0.015
        and m["f1"] >= 0.65
    ):
        raise ValueError("Promotion refusée")
    return "review-only"


def run():
    start = time.perf_counter()
    proc = psutil.Process()
    mem0 = proc.memory_info().rss
    raw = MANIFEST.read_bytes()
    count, parts = prepare(Path("build/ember"), json.loads(raw))
    LAB.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="pe23-", dir=LAB))
    split_info = {}
    for name, (x, y) in zip(("train", "validation", "test"), parts, strict=True):
        split_info[name] = {
            "rows": len(y),
            "positive": int(y.sum()),
            "sha256": digest(x.tobytes() + y.astype("u1").tobytes()),
        }
        np.savez_compressed(folder / (name + ".npz"), x=x, y=y)
    (x, y), (vx, vy), (tx, ty) = parts
    logs = np.log1p(x.astype("float64"))
    mean = logs.mean(axis=0)
    scale = np.maximum(logs.std(axis=0), 1e-6)

    def norm(a):
        return np.clip((np.log1p(a.astype("float64")) - mean) / scale, -8, 8).astype(
            "float32"
        )

    def sigmoid(z):
        return 1 / (1 + np.exp(-np.clip(z, -50, 50)))

    xnorm = norm(x).astype("float64")
    weights = np.random.default_rng(SEED).normal(0, 0.001, 23)
    bias = 0.0
    for _ in range(150):
        err = sigmoid(xnorm @ weights + bias) - y
        weights -= 0.1 * (xnorm.T @ err / len(y) + 0.001 * weights)
        bias -= 0.1 * err.mean()
    valid = sigmoid(norm(vx) @ weights + bias)
    threshold = float(np.quantile(valid[vy == 0], 0.99, method="higher")) + 1e-5
    checkpoint = {
        "weights": weights.tolist(),
        "bias": float(bias),
        "mean": mean.tolist(),
        "scale": scale.tolist(),
        "threshold": threshold,
    }
    (folder / "checkpoint.json").write_text(json.dumps(checkpoint))
    model = export(weights, bias)
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    session = ort.InferenceSession(model, opts, providers=["CPUExecutionProvider"])
    probe = norm(np.vstack([tx, np.zeros((1, 23)), np.full((1, 23), 4294967295)]))
    tick = time.perf_counter()
    scores = session.run(None, {"normalized": probe})[0].ravel()
    latency = (time.perf_counter() - tick) * 1000
    expected = sigmoid(probe @ weights + bias)
    np.testing.assert_allclose(scores, expected, rtol=0, atol=2e-5)
    np.testing.assert_array_equal(scores >= threshold, expected >= threshold)
    report = {
        "version": "pe23-logistic-v1",
        "seed": SEED,
        "epochs": 150,
        "lr": 0.1,
        "l2": 0.001,
        "manifest": digest(raw),
        "rows": count,
        "partitions": split_info,
        "threshold": threshold,
        "validation": assess(vy, valid, threshold),
        "validation_grid": thresholds(vy, valid),
        "test": assess(ty, scores[:-2], threshold),
        "parity": float(np.max(abs(scores - expected))),
        "onnx": digest(model),
        "batch_ms": latency,
        "elapsed_s": time.perf_counter() - start,
        "rss_start": mem0,
        "rss_end": proc.memory_info().rss,
        "ram": psutil.virtual_memory().total,
        "cpu": platform.machine(),
        "cores": psutil.cpu_count(),
        "provider": "CPU",
        "python": sys.version.split()[0],
        "numpy": np.__version__,
        "onnxruntime": ort.__version__,
        "onnx_version": onnx.__version__,
    }
    try:
        report["decision"] = review(report)
    except ValueError:
        report["decision"] = "rejected"
    (folder / "candidate.onnx").write_bytes(model)
    (folder / "report.json").write_text(json.dumps(report, indent=2))
    print(folder, report["decision"], report["test"])
    return report


if __name__ == "__main__":
    run()
