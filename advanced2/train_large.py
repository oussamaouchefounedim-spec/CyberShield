"""Train from two pinned metadata tables. Never read or execute source binaries."""

import csv
import gzip
import hashlib
import json
import os
import struct
from pathlib import Path

import numpy as np

from offline import FIELDS

DATA_ROOT = Path(os.environ.get("CYBERSHIELD_TRAINING_DATA_ROOT", "build"))
BUILD = Path(os.environ.get("CYBERSHIELD_TRAINING_OUTPUT_ROOT", "build"))
OLD = Path(os.environ.get("CYBERSHIELD_TRAINING_BASELINE_ROOT", "baseline"))
DATA = [
    (
        "headers.csv",
        "3f63b88f9d9563394ece5c28bf90fffeDE46f241dac0d30e0228bb78febaff37".lower(),
    ),
    (
        "large.csv.gz",
        "09899fffc8cbc864e31bdf13c08c2e762de4a760053875a0ae39e7f1fd90e62e",
    ),
]


def load():
    rows = {}
    counts = {}
    for index, (file, sha) in enumerate(DATA):
        path = DATA_ROOT / file
        if hashlib.sha256(path.read_bytes()).hexdigest() != sha:
            raise ValueError(file)
        count = eligible = 0
        with (gzip.open if index else open)(
            path, "rt", encoding="latin1", newline=""
        ) as stream:
            for r in csv.DictReader(stream, delimiter="|" if index else ","):
                count += 1
                if r["Machine"] != "332" or r["SizeOfOptionalHeader"] != "224":
                    continue
                if not index and r["Magic"] != "267":
                    continue
                if index:
                    r["NumberOfSections"] = r["SectionsNb"]
                y = 1 - int(r["legitimate"]) if index else int(r["class"])
                assert y in (0, 1)
                vector = struct.pack("<28f", *(float(r[k]) for k in FIELDS))
                rows[vector] = rows.get(vector, 0) | (1 << y) | (4 if not index else 0)
                eligible += 1
        counts[file] = {"total": count, "eligible": eligible}
    counts["conflicting"] = sum((v & 3) == 3 for v in rows.values())
    counts["duplicate_rows"] = sum(counts[f]["eligible"] for f, _ in DATA) - len(rows)
    # Group records that differ only by sizes, entry point or load address.
    keep = [
        i
        for i, k in enumerate(FIELDS)
        if k
        not in (
            "SizeOfCode",
            "SizeOfInitializedData",
            "SizeOfUninitializedData",
            "AddressOfEntryPoint",
            "ImageBase",
            "SizeOfImage",
        )
    ]
    vectors = []
    for raw, flags in rows.items():
        if flags & 3 == 3:
            continue
        x = np.frombuffer(raw, dtype="<f4")
        group = hashlib.sha256(x[keep].tobytes()).digest()[:8]
        vectors.append((raw, group, flags))
    seen = {g for _, g, f in vectors if f & 4}
    # Keep whole groups represented in the prior corpus away from the new comparison test.
    subsets = [[], [], []]
    for raw, g, f in vectors:
        bucket = int.from_bytes(g, "little") % 100
        part = 0 if g in seen or bucket < 70 else 1 if bucket < 85 else 2
        subsets[part].append((raw, f))
    counts["groups"] = len({g for _, g, _ in vectors})
    result = []
    for subset in subsets:
        x = np.frombuffer(b"".join(v for v, _ in subset), dtype="<f4").reshape(
            -1, len(FIELDS)
        )
        y = np.array([int((f & 3) == 2) for _, f in subset])
        result.append((x, y))
    return result, counts


def metrics(y, scores, t):
    pred = scores >= t
    tp = int(sum(pred & (y == 1)))
    fp = int(sum(pred & (y == 0)))
    fn = int(sum(~pred & (y == 1)))
    tn = int(sum(~pred & (y == 0)))
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": tp / max(1, tp + fp),
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / (fp + tn),
    }


def predict(raw, x):
    import onnxruntime as ort

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 2
    opts.log_severity_level = 3
    sess = ort.InferenceSession(raw, opts, providers=["CPUExecutionProvider"])
    return sess.run(None, {"features": x})[1][:, 1]


def main():
    ((x, y), (vx, vy), (tx, ty)), counts = load()
    print(counts, len(y), len(vy), len(ty), flush=True)
    from lightgbm import LGBMClassifier
    from onnxmltools import convert_lightgbm
    from onnxmltools.convert.common.data_types import FloatTensorType

    best = None
    validation = []
    for leaves, rounds in [(12, 150), (24, 230), (40, 250)]:
        model = LGBMClassifier(
            n_estimators=rounds,
            num_leaves=leaves,
            max_depth=8,
            learning_rate=0.055,
            min_child_samples=35,
            random_state=42,
            colsample_bytree=0.85,
            n_jobs=2,
            verbosity=-1,
            class_weight="balanced",
        )
        model.fit(x, y)
        scores = model.booster_.predict(vx)
        threshold = max(
            0.5, float(np.quantile(scores[vy == 0], 0.992, method="higher")) + 1e-5
        )
        score = metrics(vy, scores, threshold)
        validation.append(
            dict(leaves=leaves, rounds=rounds, threshold=threshold, **score)
        )
        print(validation[-1], flush=True)
        if best is None or score["recall"] > best[0]:
            best = (score["recall"], model, threshold)
    _, model, threshold = best
    onnx = convert_lightgbm(
        model,
        initial_types=[("features", FloatTensorType([None, len(FIELDS)]))],
        target_opset=15,
        zipmap=False,
    )
    onnx.graph.output[0].type.tensor_type.shape.dim[0].dim_param = "N"
    raw = onnx.SerializeToString()
    scores = predict(raw, tx)
    np.testing.assert_allclose(scores, model.booster_.predict(tx), atol=2e-5)
    previous = predict((OLD / "pe.onnx").read_bytes(), tx)
    result = dict(
        train=len(y),
        validation=len(vy),
        test=len(ty),
        threshold=threshold,
        **metrics(ty, scores, threshold),
        baseline=metrics(ty, previous, 0.88),
        sources=counts,
        candidates=validation,
    )
    print(result, flush=True)
    (BUILD / "pe.onnx").write_bytes(raw)
    (BUILD / "pe_metrics.json").write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
