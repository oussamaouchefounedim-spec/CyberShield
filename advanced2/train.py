"""Train an experimental classifier on numeric data only."""

import argparse
import csv
import json
from pathlib import Path

import numpy as np
import onnxruntime as ort
from onnx import TensorProto, checker, helper, numpy_helper


def train(csv_path, output):
    groups = {"train": [], "validation": [], "test": []}
    seen = set()
    with Path(csv_path).open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            if not row["id"] or row["id"] in seen:
                raise ValueError("Identifiant vide ou dupliqué")
            seen.add(row["id"])
            features = [
                float(row[k]) for k in ("size", "entropy", "mz", "suffixes", "label")
            ]
            if not np.isfinite(features).all() or features[-1] not in (0, 1):
                raise ValueError("Données invalides")
            groups[row["split"]].append(features)
    for k, data in groups.items():
        if {r[-1] for r in data} != {0, 1}:
            raise ValueError("Deux classes requises dans " + k)
        arr = np.array(data, dtype=np.float64)
        groups[k] = (arr[:, :4], arr[:, 4:])
    x, y = groups["train"]
    mean = x.mean(axis=0)
    scale = x.std(axis=0)
    scale[scale == 0] = 1

    def norm(a):
        return (a - mean) / scale

    def sigmoid(z):
        return 1 / (1 + np.exp(-np.clip(z, -40, 40)))

    w = np.zeros((4, 1))
    b = np.zeros(1)
    vx, vy = groups["validation"]
    best = float("inf")
    for step in range(500):
        err = sigmoid(norm(x) @ w + b) - y
        w -= 0.1 * (norm(x).T @ err / len(x) + 0.001 * w)
        b -= 0.1 * err.mean()
        loss = np.mean((sigmoid(norm(vx) @ w + b) - vy) ** 2)
        if loss < best:
            best = loss
            weights = w / scale[:, None]
            bias = b - mean @ weights
    graph = helper.make_graph(
        [
            helper.make_node("Gemm", ["input", "weights", "bias"], ["logits"]),
            helper.make_node("Sigmoid", ["logits"], ["score"]),
        ],
        "CyberShield-Features-v1",
        [helper.make_tensor_value_info("input", TensorProto.FLOAT, [None, 4])],
        [helper.make_tensor_value_info("score", TensorProto.FLOAT, [None, 1])],
        [
            numpy_helper.from_array(weights.astype("float32"), "weights"),
            numpy_helper.from_array(bias.astype("float32"), "bias"),
        ],
    )
    model = helper.make_model(
        graph, opset_imports=[helper.make_opsetid("", 17)], ir_version=9
    )
    checker.check_model(model)
    raw = model.SerializeToString()
    tx, ty = groups["test"]
    scores = ort.InferenceSession(raw, providers=["CPUExecutionProvider"]).run(
        None, {"input": tx.astype("float32")}
    )[0]
    np.testing.assert_allclose(scores, sigmoid(tx @ weights + bias), atol=1e-5)
    pred = scores >= 0.8
    tp = int((pred & (ty == 1)).sum())
    fp = int((pred & (ty == 0)).sum())
    fn = int((~pred & (ty == 1)).sum())
    metrics = {
        "samples": len(tx),
        "precision": tp / max(1, tp + fp),
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / int((ty == 0).sum()),
        "threshold": 0.8,
    }
    with Path(output).open("xb") as f:
        f.write(raw)
    return metrics


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("csv")
    cli.add_argument("output")
    args = cli.parse_args()
    print(json.dumps(train(args.csv, args.output), indent=2))
